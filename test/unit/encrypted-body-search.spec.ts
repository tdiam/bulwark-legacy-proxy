import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ImapFlow } from "imapflow";
import { Store } from "../../src/state/store.js";
import { GmailStore } from "../../src/gmail/store.js";
import { GmailMail } from "../../src/gmail/mail.js";
import { emailQuery, resetFolderSearchCache } from "../../src/jmap/methods/email.js";
import { filterHasBody, mimeTreeIsEncrypted } from "../../src/jmap/bodyFilters.js";
import { encodeEmailId, encodeMailboxId } from "../../src/mapping/ids.js";

describe("body filter helpers", () => {
  it("finds a body condition anywhere in the filter tree", () => {
    expect(filterHasBody({ body: "secret" })).toBe(true);
    expect(filterHasBody({ operator: "AND", conditions: [{ from: "a" }, { body: "x" }] })).toBe(true);
    expect(
      filterHasBody({
        operator: "OR",
        conditions: [{ subject: "s" }, { operator: "NOT", conditions: [{ body: "x" }] }],
      }),
    ).toBe(true);
    expect(filterHasBody({ text: "secret" })).toBe(false);
    expect(filterHasBody({ operator: "AND", conditions: [{ from: "a" }, { subject: "s" }] })).toBe(false);
  });

  it("recognises PGP/MIME and S/MIME structures, including nested parts", () => {
    expect(mimeTreeIsEncrypted({ type: "text/plain" })).toBe(false);
    expect(mimeTreeIsEncrypted({ type: "multipart/mixed", childNodes: [{ type: "text/plain" }] })).toBe(false);
    expect(mimeTreeIsEncrypted({ type: "multipart/encrypted", childNodes: [] })).toBe(true);
    expect(mimeTreeIsEncrypted({ type: "application/pkcs7-mime" })).toBe(true);
    expect(
      mimeTreeIsEncrypted({
        type: "multipart/mixed",
        childNodes: [{ type: "text/plain" }, { type: "application/pkcs7-mime" }],
      }),
    ).toBe(true);
    // Gmail API payload shape, including a Content-Type header fallback.
    expect(
      mimeTreeIsEncrypted({
        mimeType: "multipart/mixed",
        headers: [{ name: "Content-Type", value: "multipart/encrypted; protocol=\"application/pgp-encrypted\"" }],
      }),
    ).toBe(true);
  });
});

let dir: string;
let store: Store;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "encbody-"));
  store = new Store(dir);
  resetFolderSearchCache();
});

afterEach(() => {
  store.db.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

const STRUCTURES: Record<number, unknown> = {
  1: { type: "text/plain", parameters: { charset: "utf-8" } },
  2: { type: "multipart/encrypted", childNodes: [{ type: "application/pgp-encrypted" }] },
  3: { type: "application/pkcs7-mime", parameters: { "smime-type": "enveloped-data" } },
};

function legacySetup(structures: Record<number, unknown | undefined> = STRUCTURES) {
  const account = store.upsertAccount({
    slug: "a",
    kind: "generic",
    host: "h",
    username: "u",
    vault: Buffer.from("v"),
  });
  const mailboxIdx = Number(
    store.prep(`INSERT INTO mailbox(account_id, name, uidvalidity) VALUES (?, 'INBOX', 7)`).run(account.id)
      .lastInsertRowid,
  );
  let fetchQuery: Record<string, unknown> | undefined;
  let fetchCalls = 0;
  let structureFetches = 0;
  const client = {
    mailbox: false as unknown,
    getMailboxLock: async (p: string) => {
      client.mailbox = { path: p, uidValidity: 7n, highestModseq: 5n };
      return { release: () => {} };
    },
    noop: async () => {},
    search: async () => [1, 2, 3, 4],
    fetch: async function* (set: string, query: Record<string, unknown>) {
      fetchCalls++;
      if (query.bodyStructure) {
        structureFetches++;
        fetchQuery = query;
      }
      const uids = set
        .split(",")
        .flatMap((part) => {
          const [a, b] = part.split(":").map(Number);
          if (b === undefined) return [a!];
          return Array.from({ length: b - a! + 1 }, (_, i) => a! + i);
        });
      for (const uid of uids) {
        if (!query.bodyStructure) {
          yield { uid, internalDate: new Date(Date.UTC(2026, 10, 1, 0, uid)) };
          continue;
        }
        const bs = structures[uid];
        yield { uid, ...(bs === undefined ? {} : { bodyStructure: bs }) };
      }
    },
  };
  const boxId = encodeMailboxId({ accountIdx: account.id, mailboxIdx });
  const idOf = (uid: number) => encodeEmailId({ accountIdx: account.id, mailboxIdx, uidvalidity: 7, uid });
  return {
    account,
    ctx: { account, client: client as unknown as ImapFlow, store },
    boxId,
    idOf,
    calls: () => fetchCalls,
    structureCalls: () => structureFetches,
    query: () => fetchQuery,
  };
}

describe("legacy Email/query body filtering", () => {
  it("excludes PGP/MIME and S/MIME candidates for a body filter, before paging and total", async () => {
    const f = legacySetup();
    const res = await emailQuery(
      {
        accountId: String(f.account.id),
        filter: { inMailbox: f.boxId, body: "needle" },
        sort: [{ property: "receivedAt", isAscending: false }],
        limit: 1,
        position: 0,
        calculateTotal: true,
      } as never,
      f.ctx as never,
    );
    // uid 1 is plaintext; uid 4 had no readable structure and is kept; 2 and 3 are encrypted.
    expect(res.total).toBe(2);
    expect(res.ids).toEqual([f.idOf(4)]);
    expect(f.structureCalls()).toBe(1);
    expect(Object.keys(f.query()!).sort()).toEqual(["bodyStructure", "uid"]);
  });

  it("excludes encrypted candidates for a body condition nested under OR", async () => {
    const f = legacySetup();
    const res = await emailQuery(
      {
        accountId: String(f.account.id),
        filter: {
          operator: "AND",
          conditions: [
            { inMailbox: f.boxId },
            { operator: "OR", conditions: [{ subject: "hello" }, { body: "needle" }] },
          ],
        },
        sort: [{ property: "receivedAt", isAscending: false }],
        calculateTotal: true,
      } as never,
      f.ctx as never,
    );
    expect(res.total).toBe(2);
    expect(new Set(res.ids)).toEqual(new Set([f.idOf(1), f.idOf(4)]));
  });

  it("leaves text searches untouched", async () => {
    const f = legacySetup();
    const res = await emailQuery(
      {
        accountId: String(f.account.id),
        filter: { inMailbox: f.boxId, text: "needle" },
        sort: [{ property: "receivedAt", isAscending: false }],
        calculateTotal: true,
      } as never,
      f.ctx as never,
    );
    expect(res.total).toBe(4);
    expect(f.structureCalls()).toBe(0);
  });

  it("serves structures from the email cache without fetching again", async () => {
    const f = legacySetup();
    const mailboxIdx = (store.prep(`SELECT id FROM mailbox WHERE name = 'INBOX'`).get() as { id: number }).id;
    store.upsertEmailCacheRows([
      {
        accountId: f.account.id,
        mailboxId: mailboxIdx,
        uidvalidity: 7,
        uid: 1,
        bodystructure: JSON.stringify(STRUCTURES[1]),
      },
      {
        accountId: f.account.id,
        mailboxId: mailboxIdx,
        uidvalidity: 7,
        uid: 2,
        bodystructure: JSON.stringify(STRUCTURES[2]),
      },
    ]);
    const res = await emailQuery(
      {
        accountId: String(f.account.id),
        filter: { inMailbox: f.boxId, body: "needle" },
        sort: [{ property: "receivedAt", isAscending: false }],
        calculateTotal: true,
      } as never,
      f.ctx as never,
    );
    expect(res.total).toBe(2);
    expect(new Set(res.ids)).toEqual(new Set([f.idOf(1), f.idOf(4)]));
    // 3 and 4 were not cached, so one structure fetch fills their gaps; 1 and 2 cost none.
    expect(f.structureCalls()).toBe(1);
  });
});

describe("Gmail API Email/query body filtering", () => {
  const email = "test@gmail.com";

  function gmailSetup() {
    const gdir = fs.mkdtempSync(path.join(os.tmpdir(), "encbody-gmail-"));
    const gstore = new GmailStore(gdir, crypto.randomBytes(32));
    const profile = { emailAddress: email, messagesTotal: 3, threadsTotal: 3, historyId: "1" };
    const labels = [{ id: "INBOX", name: "INBOX", type: "system", messagesTotal: 3, messagesUnread: 0 }];
    const payloads: Record<string, unknown> = {
      a: { mimeType: "text/plain", headers: [{ name: "Subject", value: "a" }] },
      b: {
        mimeType: "multipart/mixed",
        headers: [{ name: "Subject", value: "b" }],
        parts: [{ mimeType: "multipart/encrypted" }],
      },
      c: {
        mimeType: "application/octet-stream",
        headers: [
          { name: "Subject", value: "c" },
          { name: "Content-Type", value: "application/pkcs7-mime; smime-type=enveloped-data" },
        ],
      },
    };
    const get = vi.fn(async (resource: string, _cost: number, _params: unknown = {}) => {
      if (resource === "profile") return profile;
      if (resource === "labels") return { labels };
      if (resource === "messages")
        return {
          messages: [
            { id: "a", threadId: "ta" },
            { id: "b", threadId: "tb" },
            { id: "c", threadId: "tc" },
          ],
        };
      if (resource.startsWith("messages/")) {
        const id = resource.slice(9);
        return {
          id,
          threadId: "t" + id,
          labelIds: ["INBOX"],
          internalDate: "1",
          payload: payloads[id],
        };
      }
      throw Error("Unexpected resource " + resource);
    });
    const mail = new GmailMail(email, { get } as never, gstore);
    return {
      mail,
      gstore,
      get,
      cleanup: () => {
        gstore.close();
        fs.rmSync(gdir, { recursive: true, force: true });
      },
    };
  }

  it("drops encrypted candidates for body filters and keeps server totals/paging on the filtered set", async () => {
    const f = gmailSetup();
    try {
      const res = (await f.mail.methods()["Email/query"]!({
        accountId: f.mail.accountId,
        filter: { body: "needle" },
        sort: [{ property: "receivedAt", isAscending: false }],
        calculateTotal: true,
        limit: 10,
      })) as { ids: string[]; total: number };
      expect(res.ids).toEqual(["m_a"]);
      expect(res.total).toBe(1);
    } finally {
      f.cleanup();
    }
  });

  it("does not filter or hydrate candidates for text-only searches", async () => {
    const f = gmailSetup();
    try {
      const res = (await f.mail.methods()["Email/query"]!({
        accountId: f.mail.accountId,
        filter: { text: "needle" },
        sort: [{ property: "receivedAt", isAscending: false }],
        calculateTotal: true,
      })) as { ids: string[]; total: number };
      expect(res.ids).toEqual(["m_a", "m_b", "m_c"]);
      expect(res.total).toBe(3);
      expect(f.get).toHaveBeenCalled();
    } finally {
      f.cleanup();
    }
  });
});

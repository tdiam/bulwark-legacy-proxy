// Helpers shared by the search backends for honest body filtering on
// encrypted mail. A JMAP `body` filter compiles into a server search over the
// stored message body, which for PGP/MIME and S/MIME mail is ciphertext. The
// proxy cannot decrypt it, so candidates whose structure is encrypted are
// removed from the result set when a filter contains a `body` condition.

/** Whether a filter tree contains at least one non-empty `body` condition, at any depth. */
export function filterHasBody(filter: unknown): boolean {
  if (!filter || typeof filter !== "object" || Array.isArray(filter)) return false;
  const f = filter as Record<string, unknown>;
  if (typeof f.operator === "string" && Array.isArray(f.conditions)) {
    return f.conditions.some(filterHasBody);
  }
  const body = f.body;
  return body !== undefined && body !== null && body !== "";
}

/** Whether a MIME content type is an end-to-end encrypted envelope type. */
export function isEncryptedContentType(type: unknown): boolean {
  if (typeof type !== "string") return false;
  const base = type.split(";")[0]!.trim().toLowerCase();
  return (
    base === "multipart/encrypted" ||
    base === "application/pkcs7-mime" ||
    base === "application/x-pkcs7-mime"
  );
}

interface MimeNode {
  type?: unknown;
  mimeType?: unknown;
  headers?: unknown;
  childNodes?: unknown;
  parts?: unknown;
  subParts?: unknown;
}

function headerContentType(headers: unknown): string | null {
  if (!Array.isArray(headers)) return null;
  for (const header of headers) {
    if (!header || typeof header !== "object") continue;
    const h = header as { name?: unknown; value?: unknown };
    if (typeof h.name === "string" && h.name.toLowerCase() === "content-type" && typeof h.value === "string") {
      return h.value;
    }
  }
  return null;
}

/**
 * Whether a MIME structure — an IMAP BODYSTRUCTURE (imapflow's parsed shape) or
 * a Gmail API payload — is an encrypted envelope: PGP/MIME
 * (`multipart/encrypted`) or S/MIME (`application/pkcs7-mime`), at the root or
 * in any nested part.
 */
export function mimeTreeIsEncrypted(node: unknown): boolean {
  if (!node || typeof node !== "object") return false;
  const n = node as MimeNode;
  const direct = typeof n.type === "string" ? n.type : typeof n.mimeType === "string" ? n.mimeType : null;
  if (isEncryptedContentType(direct) || isEncryptedContentType(headerContentType(n.headers))) return true;
  for (const key of ["childNodes", "parts", "subParts"] as const) {
    const children = n[key];
    if (Array.isArray(children) && children.some(mimeTreeIsEncrypted)) return true;
  }
  return false;
}

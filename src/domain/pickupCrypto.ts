import crypto from "node:crypto";
import { DomainHttpError } from "./handoffValidator";

export interface WrappedIdentityEnvelope {
  algorithm: "AES-256-GCM";
  iv_b64: string;
  ciphertext_b64: string;
  aad: string;
}

const BLIND_CASE_ID_RE = /^CASE-[0-9A-HJKMNP-TV-Z]{16,32}$/;
const CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function isValidBlindCaseId(id: unknown): id is string {
  return typeof id === "string" && BLIND_CASE_ID_RE.test(id);
}

export function generateBlindCaseId(): string {
  const bytes = crypto.randomBytes(16); // 128-bit CSPRNG
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += CROCKFORD_ALPHABET[(value << (5 - bits)) & 31];
  }
  return `CASE-${out}`;
}

export function validateWrappedEnvelope(env: unknown, expectedBlindCaseId: string): WrappedIdentityEnvelope {
  if (!env || typeof env !== "object") {
    throw new DomainHttpError(400, "INVALID_ENVELOPE", "暗号封筒（client_wrapped_identity）が不正です。");
  }
  const e = env as Record<string, unknown>;
  if (e.algorithm !== "AES-256-GCM") {
    throw new DomainHttpError(400, "INVALID_ENVELOPE_ALG", "暗号封筒アルゴリズムが不正です。");
  }
  if (e.aad !== expectedBlindCaseId) {
    throw new DomainHttpError(400, "INVALID_ENVELOPE_AAD", "暗号封筒のAADが案件IDと一致しません。");
  }
  if (typeof e.iv_b64 !== "string" || typeof e.ciphertext_b64 !== "string") {
    throw new DomainHttpError(400, "INVALID_ENVELOPE_FIELDS", "暗号封筒のデータ形式が不正です。");
  }
  const iv = Buffer.from(e.iv_b64, "base64");
  const ct = Buffer.from(e.ciphertext_b64, "base64");
  if (iv.length !== 12) {
    throw new DomainHttpError(400, "INVALID_ENVELOPE_IV", "AES-GCM IV長は12バイトである必要があります。");
  }
  if (ct.length < 32 || ct.length > 65536) {
    throw new DomainHttpError(400, "INVALID_ENVELOPE_CT", "暗号封筒サイズが不適切です。");
  }
  return {
    algorithm: "AES-256-GCM",
    iv_b64: e.iv_b64,
    ciphertext_b64: e.ciphertext_b64,
    aad: expectedBlindCaseId
  };
}

/**
 * Encrypts identity JSON with client K_pickup (32 bytes) and AAD = blindCaseId.
 * Mirrors browser Web Crypto AES-GCM format (ciphertext || 16-byte tag).
 */
export function encryptIdentityWithPickupKey(
  identityObj: Record<string, string>,
  kPickup: Buffer,
  blindCaseId: string
): WrappedIdentityEnvelope {
  if (kPickup.length !== 32) throw new Error("K_pickup must be 32 bytes.");
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", kPickup, iv);
  cipher.setAAD(Buffer.from(blindCaseId, "utf8"));
  const pt = Buffer.from(JSON.stringify(identityObj), "utf8");
  const encrypted = Buffer.concat([cipher.update(pt), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    algorithm: "AES-256-GCM",
    iv_b64: iv.toString("base64"),
    ciphertext_b64: Buffer.concat([encrypted, tag]).toString("base64"),
    aad: blindCaseId
  };
}

/**
 * Decrypts identity JSON in RAM only when the applicant presents K_pickup.
 * Never persists K_pickup.
 */
export function decryptIdentityWithPickupKey(
  envelope: WrappedIdentityEnvelope,
  kPickup: Buffer,
  blindCaseId: string
): Record<string, string> {
  if (kPickup.length !== 32) throw new Error("Invalid K_pickup length.");
  if (envelope.aad !== blindCaseId) throw new Error("AAD mismatch.");
  const iv = Buffer.from(envelope.iv_b64, "base64");
  const combined = Buffer.from(envelope.ciphertext_b64, "base64");
  if (combined.length <= 16) throw new Error("Ciphertext too short.");
  const ct = combined.subarray(0, combined.length - 16);
  const tag = combined.subarray(combined.length - 16);
  const decipher = crypto.createDecipheriv("aes-256-gcm", kPickup, iv);
  decipher.setAAD(Buffer.from(blindCaseId, "utf8"));
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  return JSON.parse(pt.toString("utf8")) as Record<string, string>;
}

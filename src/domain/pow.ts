import crypto from "node:crypto";
import { DomainHttpError } from "./errors";

export const DEFAULT_POW_DIFFICULTY = 12; // ~4,096 hashes (~5ms in browser Web Crypto, deters bulk curl floods)

export interface PowReplayStore {
  consumePowOnce(powHash: string, ttlMs: number): Promise<boolean>;
}

export function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

export function hasLeadingZeroBits(digest: Buffer, bits: number): boolean {
  const fullBytes = Math.floor(bits / 8);
  const remBits = bits % 8;
  for (let i = 0; i < fullBytes; i++) {
    if (digest[i] !== 0) return false;
  }
  if (remBits > 0) {
    const mask = (0xff << (8 - remBits)) & 0xff;
    if ((digest[fullBytes] & mask) !== 0) return false;
  }
  return true;
}

export function solvePow(kind: "telemetry" | "pdca", canonicalPayloadJson: string, difficultyBits: number = DEFAULT_POW_DIFFICULTY): {
  payloadSha256: string;
  nonce: string;
  powHash: string;
} {
  const payloadSha256 = sha256Hex(canonicalPayloadJson);
  let counter = 0;
  const salt = crypto.randomBytes(4).toString("hex");
  while (true) {
    const nonce = `${salt}-${counter}`;
    const preimage = `scs-v3:${kind}:${payloadSha256}:${nonce}`;
    const digest = crypto.createHash("sha256").update(preimage, "utf8").digest();
    if (hasLeadingZeroBits(digest, difficultyBits)) {
      return { payloadSha256, nonce, powHash: digest.toString("hex") };
    }
    counter += 1;
  }
}

export async function verifyAndConsumePow(params: {
  kind: "telemetry" | "pdca";
  canonicalPayloadJson: string;
  nonce: unknown;
  difficultyBits?: number;
  replayStore: PowReplayStore;
}): Promise<void> {
  if (typeof params.nonce !== "string" || params.nonce.length < 1 || params.nonce.length > 64 || !/^[a-zA-Z0-9_-]+$/.test(params.nonce)) {
    throw new DomainHttpError(403, "POW_MISSING", "送信整合性トークン（PoW nonce）が不正です。");
  }
  const bits = params.difficultyBits ?? DEFAULT_POW_DIFFICULTY;
  const payloadSha256 = sha256Hex(params.canonicalPayloadJson);
  const preimage = `scs-v3:${params.kind}:${payloadSha256}:${params.nonce}`;
  const digest = crypto.createHash("sha256").update(preimage, "utf8").digest();

  if (!hasLeadingZeroBits(digest, bits)) {
    throw new DomainHttpError(403, "POW_INVALID", "送信整合性トークン（PoW）の検証に失敗しました。");
  }

  const powHash = digest.toString("hex");
  const fresh = await params.replayStore.consumePowOnce(powHash, 15 * 60 * 1000);
  if (!fresh) {
    throw new DomainHttpError(403, "POW_REPLAY", "同一の送信トークンは再利用できません。");
  }
}

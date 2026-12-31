import crypto from "node:crypto";
import { DomainHttpError } from "./handoffValidator";

// Official Cloudflare Turnstile always-pass dummy keys (safe public test values).
export const TURNSTILE_TEST_SITE_KEY = "1x00000000000000000000AA";
export const TURNSTILE_TEST_SECRET_KEY = "1x0000000000000000000000000000000AA";

export interface TurnstileStore {
  consumeTokenOnce(tokenHash: string, action: string, ttlMs: number): Promise<boolean>;
}

export interface TurnstileVerifyResponse {
  success: boolean;
  action?: string;
  "error-codes"?: string[];
}

export type TurnstileHttpFetcher = (
  url: string,
  init: { method: string; headers: Record<string, string>; body: string }
) => Promise<{ ok: boolean; json(): Promise<unknown> }>;

export interface TurnstileConfig {
  secretKey: string;
  isTestKey: boolean;
  store: TurnstileStore;
  fetcher?: TurnstileHttpFetcher;
}

export function hashTurnstileToken(token: string): string {
  return crypto.createHash("sha256").update(token, "utf8").digest("hex");
}

export async function verifyAndConsumeTurnstile(
  token: unknown,
  expectedAction: string,
  remoteIp: string | undefined,
  cfg: TurnstileConfig
): Promise<void> {
  if (typeof token !== "string" || token.trim().length < 5 || token.length > 4096) {
    throw new DomainHttpError(403, "TURNSTILE_MISSING", "ロボット検証（Turnstile）トークンが必要です。");
  }
  const cleanToken = token.trim();
  const tokenHash = hashTurnstileToken(cleanToken);

  const form = new URLSearchParams();
  form.set("secret", cfg.secretKey);
  form.set("response", cleanToken);
  if (remoteIp) form.set("remoteip", remoteIp);

  const fetchFn: TurnstileHttpFetcher =
    cfg.fetcher ??
    (async (url, init) => {
      const res = await fetch(url, init);
      return { ok: res.ok, json: () => res.json() };
    });

  let data: TurnstileVerifyResponse;
  try {
    const res = await fetchFn("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString()
    });
    if (!res.ok) {
      throw new DomainHttpError(403, "TURNSTILE_VERIFY_FAILED", "ロボット検証サーバーへの確認に失敗しました。");
    }
    data = (await res.json()) as TurnstileVerifyResponse;
  } catch (err) {
    if (err instanceof DomainHttpError) throw err;
    throw new DomainHttpError(403, "TURNSTILE_VERIFY_FAILED", "ロボット検証の確認中にエラーが発生しました。");
  }

  if (!data || data.success !== true) {
    throw new DomainHttpError(403, "TURNSTILE_INVALID", "ロボット検証に失敗しました。もう一度お試しください。");
  }

  // Cloudflare's dummy test secret returns no custom action field; enforce strictly on production keys.
  if (!cfg.isTestKey || data.action !== undefined) {
    if (data.action !== expectedAction) {
      throw new DomainHttpError(403, "TURNSTILE_ACTION_MISMATCH", "ロボット検証アクションが一致しません。");
    }
  }

  // Single-use consumption prevents token replay attacks.
  const fresh = await cfg.store.consumeTokenOnce(tokenHash, expectedAction, 10 * 60 * 1000);
  if (!fresh) {
    throw new DomainHttpError(403, "TURNSTILE_REPLAY", "使用済みのロボット検証トークンは再利用できません。");
  }
}

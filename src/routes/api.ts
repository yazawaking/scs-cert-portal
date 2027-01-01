import crypto from "node:crypto";
import { IncomingMessage, ServerResponse } from "node:http";
import { DomainHttpError, parseSafeJsonObject } from "../domain/errors";
import { logSafeEvent } from "../domain/logger";
import { validatePdcaInput } from "../domain/pdcaFeedback";
import { DEFAULT_POW_DIFFICULTY, verifyAndConsumePow } from "../domain/pow";
import { validateTelemetryInput } from "../domain/telemetryV3";
import { TelemetryAndPdcaRepository } from "../repositories/types";

export interface ApiDependencies {
  repo: TelemetryAndPdcaRepository;
  powDifficultyBits?: number;
  now?: () => Date;
  allowedOrigins?: ReadonlySet<string>;
}

const DEFAULT_ALLOWED_ORIGINS: ReadonlySet<string> = new Set([
  "https://yazawaking.github.io",
  "https://scs-hyoka.com",
  "https://www.scs-hyoka.com",
  "http://localhost:8080",
  "http://127.0.0.1:8080"
]);

const MAX_BODY_BYTES = 16 * 1024; // Strict 16KB cap (prevents large payload smuggling)

export class SlidingRateLimiter {
  private readonly buckets = new Map<string, number[]>();

  public checkAndRecord(key: string, maxRequests: number, windowMs: number, nowMs: number): boolean {
    const arr = (this.buckets.get(key) ?? []).filter((t) => nowMs - t < windowMs);
    if (arr.length >= maxRequests) {
      this.buckets.set(key, arr);
      return false;
    }
    arr.push(nowMs);
    this.buckets.set(key, arr);
    return true;
  }
}

function getHashedIpBucket(req: IncomingMessage): string {
  const xff = req.headers["x-forwarded-for"];
  const raw = typeof xff === "string" ? xff.split(",")[0].trim() : req.socket.remoteAddress ?? "unknown";
  // Ephemeral in-memory hash only — raw IP is never stored or logged.
  return crypto.createHash("sha256").update(raw).digest("hex").slice(0, 16);
}

function readBodyWithLimit(req: IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        req.destroy();
        reject(new DomainHttpError(413, "PAYLOAD_TOO_LARGE", "リクエストサイズが上限（16KB）を超えています。"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", () => reject(new DomainHttpError(400, "READ_ERROR", "読み込みエラーが発生しました。")));
  });
}

function applyCorsHeaders(req: IncomingMessage, res: ServerResponse, allowedOrigins: ReadonlySet<string>): void {
  const origin = req.headers.origin;
  if (typeof origin === "string" && allowedOrigins.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    res.setHeader("Access-Control-Max-Age", "600");
  }
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  });
  res.end(JSON.stringify(body));
}

export function createApiHandler(deps: ApiDependencies) {
  const limiter = new SlidingRateLimiter();
  const allowedOrigins = deps.allowedOrigins ?? DEFAULT_ALLOWED_ORIGINS;
  const powBits = deps.powDifficultyBits ?? DEFAULT_POW_DIFFICULTY;
  const getNow = deps.now ?? (() => new Date());

  return async function handleApi(req: IncomingMessage, res: ServerResponse, pathname: string): Promise<boolean> {
    if (!pathname.startsWith("/api/")) return false;
    applyCorsHeaders(req, res, allowedOrigins);

    const method = req.method ?? "GET";
    if (method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return true;
    }

    const ipKey = getHashedIpBucket(req);
    const now = getNow();
    const startMs = Date.now();

    try {
      // GET /api/v3/health (and /api/v1/health compatibility)
      if (method === "GET" && (pathname === "/api/v3/health" || pathname === "/api/v1/health")) {
        sendJson(res, 200, {
          status: "ok",
          version: "3.0.0",
          architecture: "ZERO_AUTH_ZERO_PII_TELEMETRY_PDCA_HUB",
          powDifficultyBits: powBits
        });
        return true;
      }

      // GET /api/v3/benchmarks
      if (method === "GET" && pathname === "/api/v3/benchmarks") {
        if (!limiter.checkAndRecord(`bench:${ipKey}`, 30, 60_000, now.getTime())) {
          logSafeEvent({ event: "rate_limited", method, route: pathname, statusCode: 429 });
          throw new DomainHttpError(429, "RATE_LIMITED", "リクエスト上限に達しました。1分後に再度お試しください。");
        }
        const benchmarks = await deps.repo.getBenchmarkSummary();
        logSafeEvent({ event: "benchmarks_queried", method, route: pathname, statusCode: 200 });
        sendJson(res, 200, { ok: true, powDifficultyBits: powBits, benchmarks });
        return true;
      }

      // POST /api/v3/telemetry
      if (method === "POST" && pathname === "/api/v3/telemetry") {
        if (!limiter.checkAndRecord(`tel:${ipKey}`, 12, 60_000, now.getTime())) {
          logSafeEvent({ event: "rate_limited", method, route: pathname, statusCode: 429 });
          throw new DomainHttpError(429, "RATE_LIMITED", "短時間の送信上限に達しました。");
        }
        const raw = await readBodyWithLimit(req, MAX_BODY_BYTES);
        const body = parseSafeJsonObject(raw, MAX_BODY_BYTES);
        const canonicalPayloadJson = JSON.stringify(body.payload ?? {});

        await verifyAndConsumePow({
          kind: "telemetry",
          canonicalPayloadJson,
          nonce: body.powNonce,
          difficultyBits: powBits,
          replayStore: deps.repo
        });

        const event = validateTelemetryInput(body.payload, now);
        await deps.repo.recordTelemetry(event);
        const benchmarks = await deps.repo.getBenchmarkSummary();

        logSafeEvent({
          event: "telemetry_recorded",
          method,
          route: pathname,
          statusCode: 201,
          durationMs: Date.now() - startMs
        });
        sendJson(res, 201, { ok: true, recordedMonth: event.month_bucket, benchmarks });
        return true;
      }

      // POST /api/v3/pdca
      if (method === "POST" && pathname === "/api/v3/pdca") {
        if (!limiter.checkAndRecord(`pdca:${ipKey}`, 15, 60_000, now.getTime())) {
          logSafeEvent({ event: "rate_limited", method, route: pathname, statusCode: 429 });
          throw new DomainHttpError(429, "RATE_LIMITED", "短時間の送信上限に達しました。");
        }
        const raw = await readBodyWithLimit(req, MAX_BODY_BYTES);
        const body = parseSafeJsonObject(raw, MAX_BODY_BYTES);
        const canonicalPayloadJson = JSON.stringify(body.payload ?? {});

        await verifyAndConsumePow({
          kind: "pdca",
          canonicalPayloadJson,
          nonce: body.powNonce,
          difficultyBits: powBits,
          replayStore: deps.repo
        });

        const signal = validatePdcaInput(body.payload, now);
        await deps.repo.recordPdcaSignal(signal);
        const backlog = await deps.repo.getPublicPdcaBacklog();

        logSafeEvent({
          event: "pdca_recorded",
          method,
          route: pathname,
          statusCode: 201,
          durationMs: Date.now() - startMs
        });
        sendJson(res, 201, { ok: true, backlog });
        return true;
      }

      // GET /api/v3/pdca/backlog (strictly structured counts only — zero free-text notes)
      if (method === "GET" && pathname === "/api/v3/pdca/backlog") {
        if (!limiter.checkAndRecord(`backlog:${ipKey}`, 30, 60_000, now.getTime())) {
          logSafeEvent({ event: "rate_limited", method, route: pathname, statusCode: 429 });
          throw new DomainHttpError(429, "RATE_LIMITED", "リクエスト上限に達しました。");
        }
        const backlog = await deps.repo.getPublicPdcaBacklog();
        logSafeEvent({ event: "backlog_queried", method, route: pathname, statusCode: 200 });
        sendJson(res, 200, { ok: true, backlog });
        return true;
      }

      sendJson(res, 404, { ok: false, code: "NOT_FOUND", message: "APIエンドポイントが見つかりません。" });
      return true;
    } catch (err) {
      if (err instanceof DomainHttpError) {
        logSafeEvent({
          event: pathname.includes("pdca") ? "pdca_rejected" : "telemetry_rejected",
          method,
          route: pathname,
          statusCode: err.statusCode,
          code: err.code
        });
        sendJson(res, err.statusCode, { ok: false, code: err.code, message: err.message });
        return true;
      }
      logSafeEvent({ event: "internal_error", method, route: pathname, statusCode: 500 });
      sendJson(res, 500, { ok: false, code: "INTERNAL_ERROR", message: "サーバー内部エラーが発生しました。" });
      return true;
    }
  };
}

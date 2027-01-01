export type SafeLogEvent =
  | "server_started"
  | "http_request"
  | "handoff_preflight_ok"
  | "handoff_preflight_rejected"
  | "case_submitted"
  | "case_submit_rejected"
  | "stage1_auto_rejected"
  | "pickup_status_ok"
  | "pickup_redeemed_and_purged"
  | "pickup_reject_acked_and_purged"
  | "reviewer_decision"
  | "crypto_verify"
  | "rate_limited"
  | "internal_error";

export interface SafeLogPayload {
  event: SafeLogEvent;
  method?: string;
  route?: string;
  statusCode?: number;
  code?: string;
  durationMs?: number;
  mode?: string;
}

/**
 * Structured allowlist logger.
 * Structurally excludes corporate_number, org_name, verified_email,
 * K_pickup, customAnswers, Authorization tokens, and raw request bodies.
 */
export function logSafeEvent(entry: SafeLogPayload): void {
  const safeRecord: Record<string, string | number> = {
    ts: new Date().toISOString(),
    event: entry.event
  };
  if (typeof entry.method === "string") safeRecord.method = entry.method.slice(0, 12);
  if (typeof entry.route === "string") safeRecord.route = entry.route.slice(0, 80);
  if (typeof entry.statusCode === "number" && Number.isFinite(entry.statusCode)) {
    safeRecord.statusCode = Math.trunc(entry.statusCode);
  }
  if (typeof entry.code === "string") safeRecord.code = entry.code.slice(0, 48);
  if (typeof entry.durationMs === "number" && Number.isFinite(entry.durationMs)) {
    safeRecord.durationMs = Math.round(entry.durationMs);
  }
  if (typeof entry.mode === "string") safeRecord.mode = entry.mode.slice(0, 32);
  process.stdout.write(`${JSON.stringify(safeRecord)}\n`);
}

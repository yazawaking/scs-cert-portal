export type SafeLogEvent =
  | "server_started"
  | "telemetry_recorded"
  | "telemetry_rejected"
  | "pdca_recorded"
  | "pdca_rejected"
  | "benchmarks_queried"
  | "backlog_queried"
  | "rate_limited"
  | "internal_error";

export interface SafeLogPayload {
  event: SafeLogEvent;
  method?: string;
  route?: string;
  statusCode?: number;
  code?: string;
  durationMs?: number;
}

/**
 * Allowlist-only structured logger.
 * Never logs IPs, headers, notes, or user payloads.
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
  process.stdout.write(`${JSON.stringify(safeRecord)}\n`);
}

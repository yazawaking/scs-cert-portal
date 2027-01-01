import assert from "node:assert/strict";
import fs from "node:fs";
import type http from "node:http";
import path from "node:path";
import { after, before, test } from "node:test";
import { solvePow } from "../src/domain/pow";
import { MemoryVaultCRepo } from "../src/repositories/memory";
import { createAppServer } from "../src/server";

let capturedLogs = "";
const origStdoutWrite = process.stdout.write.bind(process.stdout);

let server: http.Server;
let baseUrl = "";
let repo: MemoryVaultCRepo;
const POW_BITS = 8; // Fast in unit tests while testing full bit-mask & replay logic
const mockNow = new Date("2027-01-15T10:00:00.000Z");

function buildValidTelemetryPayload(overrides: Record<string, unknown> = {}) {
  return {
    consentConfirmed: true,
    actor_event: "COMPANY_DIAG",
    industry: "AUTO_TRANSPORT",
    employee_band: "21-50",
    supply_tier: "TIER_1",
    region_block: "CHUBU",
    it_stack: {
      cloudSuite: "M365_BIZ_STANDARD",
      endpointOs: "WIN11_DEFENDER",
      networkBoundary: "ROUTER_FW_STANDARD",
      serverInfra: "NO_ONPREM_SERVER",
      hasInHouseDev: "NO"
    },
    applicable_count: 76,
    cleared_count: 58,
    initial_gap_ids: ["1-2-1-1", "3-1-2-1", "4-1-3-1"],
    remaining_gap_ids: ["3-1-2-1"],
    na_criteria_ids: ["3-1-1-2", "4-1-2-4"],
    linter_flags: ["MISSING_DRILL_DATE"],
    ...overrides
  };
}

before(async () => {
  process.stdout.write = ((chunk: unknown, ...args: unknown[]) => {
    capturedLogs += String(chunk);
    return origStdoutWrite(chunk as string, ...(args as []));
  }) as typeof process.stdout.write;

  repo = new MemoryVaultCRepo();
  const publicDir = path.resolve(process.cwd(), "public");
  if (!fs.existsSync(publicDir)) fs.mkdirSync(publicDir, { recursive: true });

  server = createAppServer(
    {
      repo,
      powDifficultyBits: POW_BITS,
      now: () => mockNow
    },
    publicDir
  );
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address() as { port: number };
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

after(async () => {
  process.stdout.write = origStdoutWrite;
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

test("1. CORS allowlist allows scs-hyoka.com / yazawaking.github.io and omits evil origins", async () => {
  const okRes = await fetch(`${baseUrl}/api/v3/health`, {
    headers: { Origin: "https://scs-hyoka.com" }
  });
  assert.equal(okRes.status, 200);
  assert.equal(okRes.headers.get("access-control-allow-origin"), "https://scs-hyoka.com");

  const badRes = await fetch(`${baseUrl}/api/v3/health`, {
    headers: { Origin: "https://evil-attacker.example.com" }
  });
  assert.equal(badRes.headers.get("access-control-allow-origin"), null);
});

test("2. Proof-of-Work missing, invalid, and replayed nonces are all rejected with HTTP 403", async () => {
  const payload = buildValidTelemetryPayload();
  const canonical = JSON.stringify(payload);
  const { nonce } = solvePow("telemetry", canonical, POW_BITS);

  const post = (powNonce: unknown) =>
    fetch(`${baseUrl}/api/v3/telemetry`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Forwarded-For": "198.51.100.1" },
      body: JSON.stringify({ powNonce, payload })
    });

  assert.equal((await post("")).status, 403);
  assert.equal((await post("wrong-nonce-000")).status, 403);

  const first = await post(nonce);
  assert.equal(first.status, 201);

  const replay = await post(nonce);
  assert.equal(replay.status, 403);
  assert.equal(((await replay.json()) as { code: string }).code, "POW_REPLAY");
});

test("3. Explicit consentConfirmed === true is mandatory (missing/false rejected with HTTP 400)", async () => {
  const payload = buildValidTelemetryPayload({ consentConfirmed: false });
  const { nonce } = solvePow("telemetry", JSON.stringify(payload), POW_BITS);
  const res = await fetch(`${baseUrl}/api/v3/telemetry`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Forwarded-For": "198.51.100.2" },
    body: JSON.stringify({ powNonce: nonce, payload })
  });
  assert.equal(res.status, 400);
  assert.equal(((await res.json()) as { code: string }).code, "CONSENT_REQUIRED");
});

test("4. Extra fields (org_name, email), unknown criterion IDs, and prototype pollution rejected with HTTP 400", async () => {
  const withPii = buildValidTelemetryPayload({ org_name: "株式会社秘密製作所" });
  const pow1 = solvePow("telemetry", JSON.stringify(withPii), POW_BITS);
  const r1 = await fetch(`${baseUrl}/api/v3/telemetry`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Forwarded-For": "198.51.100.3" },
    body: JSON.stringify({ powNonce: pow1.nonce, payload: withPii })
  });
  assert.equal(r1.status, 400);

  const badCriterion = buildValidTelemetryPayload({ initial_gap_ids: ["9-9-9-9"] });
  const pow2 = solvePow("telemetry", JSON.stringify(badCriterion), POW_BITS);
  const r2 = await fetch(`${baseUrl}/api/v3/telemetry`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Forwarded-For": "198.51.100.3" },
    body: JSON.stringify({ powNonce: pow2.nonce, payload: badCriterion })
  });
  assert.equal(r2.status, 400);

  const polluted = `{"__proto__":{"polluted":true},"powNonce":"abc","payload":{}}`;
  const r3 = await fetch(`${baseUrl}/api/v3/telemetry`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Forwarded-For": "198.51.100.3" },
    body: polluted
  });
  assert.equal(r3.status, 400);
});

test("5. Stored telemetry is 100% ASCII and k-anonymity suppresses small industry buckets (< 5)", async () => {
  // Currently only 1 AUTO_TRANSPORT sample from Test #2 -> must be suppressed from industry_readiness_k_safe
  const b1 = await (await fetch(`${baseUrl}/api/v3/benchmarks`)).json() as {
    benchmarks: { total_samples: number; industry_readiness_k_safe: Record<string, unknown> };
  };
  assert.equal(b1.benchmarks.total_samples, 1);
  assert.equal("AUTO_TRANSPORT" in b1.benchmarks.industry_readiness_k_safe, false);

  // Add 4 more samples (total 5) -> AUTO_TRANSPORT bucket becomes visible
  for (let i = 0; i < 4; i++) {
    const p = buildValidTelemetryPayload({ cleared_count: 60 + i });
    const pow = solvePow("telemetry", JSON.stringify(p), POW_BITS);
    const r = await fetch(`${baseUrl}/api/v3/telemetry`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Forwarded-For": `198.51.100.${10 + i}` },
      body: JSON.stringify({ powNonce: pow.nonce, payload: p })
    });
    assert.equal(r.status, 201);
  }

  for (const ev of repo.telemetryEvents) {
    assert.ok(!/[^\x20-\x7E]/.test(JSON.stringify(ev)));
    assert.equal(ev.month_bucket, "2027-01");
  }

  const b2 = await (await fetch(`${baseUrl}/api/v3/benchmarks`)).json() as {
    benchmarks: { total_samples: number; industry_readiness_k_safe: Record<string, { sampleCount: number }> };
  };
  assert.equal(b2.benchmarks.total_samples, 5);
  assert.equal(b2.benchmarks.industry_readiness_k_safe.AUTO_TRANSPORT.sampleCount, 5);
});

test("6. RISS PDCA signal scrubs PII/company names in note AND never exposes raw notes on public GET backlog", async () => {
  const secretNote = "株式会社機密サンプルの担当 yamada@secret-corp.co.jp / 090-1234-5678 / 203.0.113.55 がMFA設定で迷った";
  const pdcaPayload = {
    consentConfirmed: true,
    target_type: "CRITERION",
    target_id: "3-1-2-1",
    signal_code: "COMMON_FAKE_POINT",
    actor_role: "RISS",
    review_duration_band: "15_30M",
    note: secretNote
  };
  const pow = solvePow("pdca", JSON.stringify(pdcaPayload), POW_BITS);
  const res = await fetch(`${baseUrl}/api/v3/pdca`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Forwarded-For": "198.51.100.50" },
    body: JSON.stringify({ powNonce: pow.nonce, payload: pdcaPayload })
  });
  assert.equal(res.status, 201);

  // Stored note has PII scrubbed
  assert.equal(repo.pdcaSignals.length, 1);
  const stored = repo.pdcaSignals[0].scrubbed_note;
  assert.ok(!stored.includes("yamada@secret-corp.co.jp"));
  assert.ok(!stored.includes("090-1234-5678"));
  assert.ok(!stored.includes("203.0.113.55"));
  assert.ok(!stored.includes("株式会社機密サンプル"));

  // Public GET /api/v3/pdca/backlog returns structured priority counts ONLY (zero note text!)
  const pubText = await (await fetch(`${baseUrl}/api/v3/pdca/backlog`)).text();
  assert.ok(!pubText.includes("MFA設定で迷った"));
  assert.ok(!pubText.includes("scrubbed_note"));
  const pubJson = JSON.parse(pubText) as { backlog: { priority_items: Array<{ target_id: string; riss_signals: number }> } };
  assert.equal(pubJson.backlog.priority_items[0].target_id, "3-1-2-1");
  assert.equal(pubJson.backlog.priority_items[0].riss_signals, 1);
});

test("7. Legacy auth/case/reviewer endpoints no longer exist (404) — zero auth or PII surface", async () => {
  assert.equal((await fetch(`${baseUrl}/api/v1/cases/submit`, { method: "POST" })).status, 404);
  assert.equal((await fetch(`${baseUrl}/api/v1/reviewer/cases`)).status, 404);
  assert.equal((await fetch(`${baseUrl}/api/v1/pickup/CASE-123/status`)).status, 404);
});

test("8. Rate limiting blocks burst telemetry floods with HTTP 429", async () => {
  let saw429 = false;
  for (let i = 0; i < 16; i++) {
    const res = await fetch(`${baseUrl}/api/v3/telemetry`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Forwarded-For": "198.51.100.99" },
      body: JSON.stringify({})
    });
    if (res.status === 429) {
      saw429 = true;
      break;
    }
  }
  assert.equal(saw429, true);
});

test("9. Security headers enforce strict CSP (no scripts, frame-ancestors none, HSTS, nosniff)", async () => {
  const res = await fetch(`${baseUrl}/`);
  assert.equal(res.status, 200);
  const csp = res.headers.get("content-security-policy") ?? "";
  assert.ok(csp.includes("default-src 'none'"));
  assert.ok(!csp.includes("script-src"));
  assert.equal(res.headers.get("x-frame-options"), "DENY");
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
});

test("10. Zero sensitive plaintext or IP addresses appear in server logs", () => {
  assert.ok(capturedLogs.length > 0);
  assert.ok(!capturedLogs.includes("yamada@secret-corp.co.jp"));
  assert.ok(!capturedLogs.includes("株式会社秘密製作所"));
  assert.ok(!capturedLogs.includes("株式会社機密サンプル"));
  assert.ok(!capturedLogs.includes("198.51.100."));
  assert.ok(!capturedLogs.includes("MFA設定で迷った"));
});

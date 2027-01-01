import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import type http from "node:http";
import path from "node:path";
import { after, before, test } from "node:test";
import { calcCorpNumCheckDigit } from "../src/domain/corpAndEmail";
import { CircuitBreakerPreScorer, DeterministicZeroCostPreScorer } from "../src/domain/deterministicScorer";
import { computePayloadSha256, getOfficialRuleIds } from "../src/domain/handoffValidator";
import {
  generateHybridSigningKeyPair,
  signCanonicalManifest,
  toPublicKeyBundle,
  verifyHybridAttestation
} from "../src/domain/hybridPqcSigner";
import { JPEG_MAX_BYTES, sanitizeJpegBuffer } from "../src/domain/jpegSanitizer";
import {
  decryptIdentityWithPickupKey,
  encryptIdentityWithPickupKey,
  generateBlindCaseId
} from "../src/domain/pickupCrypto";
import {
  MemoryBlindVaultRepo,
  MemoryIdentityVaultRepo,
  MemoryTelemetryVaultRepo,
  MemoryTurnstileStore
} from "../src/repositories/memory";
import { createAppServer } from "../src/server";

let capturedLogs = "";
const origStdoutWrite = process.stdout.write.bind(process.stdout);

function makeValidCorpNumber(base12: string): string {
  return String(calcCorpNumCheckDigit(base12)) + base12;
}

const TEST_CORP_NUM = makeValidCorpNumber("912345678901");
const TEST_ORG_NAME = "株式会社テスト工業セキュリティ検証";
const TEST_EMAIL = "security-lead@verify-corp.example.co.jp";
const TEST_REVIEWER_EMAIL = "riss-reviewer@example.com";
const TEST_SECRET_NOTE = "極秘フレーズXYZ987654321";

function buildValidHandoff(overrides: {
  org_name?: string;
  corporate_number?: string;
  dept_email?: string;
  customAnswers?: Record<string, string>;
  readyForCertification?: boolean;
  omitCriterion?: string;
  tamperHash?: boolean;
  last_inspection_date?: string;
  industry_coarse?: string;
  employee_band?: string;
  region_block?: string;
} = {}) {
  const allIds = getOfficialRuleIds();
  const criterionDone: Record<string, boolean> = {};
  for (const cid of allIds) {
    if (cid === overrides.omitCriterion) continue;
    criterionDone[cid] = true;
  }
  const today = new Date();
  const isoToday = `${today.getUTCFullYear()}-${String(today.getUTCMonth() + 1).padStart(2, "0")}-${String(today.getUTCDate()).padStart(2, "0")}`;

  const payload = {
    env: {
      cloudSuite: "M365_BIZ_STANDARD",
      endpointOs: "WIN11_DEFENDER",
      serverInfra: "ONPREM_SERVER",
      networkBoundary: "ROUTER_FW_STANDARD",
      hasInHouseDev: "YES",
      scopeFlags: {
        sharesConfidentialWithPartners: true,
        storesHighConfidentialInCloud: true,
        hasBcpCriticalSystem: true,
        hasDispatchOrSeconded: false,
        hasGuestWifi: true
      }
    },
    clusterAnswers: { "CL-01": "DONE" },
    criterionDone,
    customAnswers: overrides.customAnswers ?? {
      "1-2-1-1": `担当部署の ${TEST_ORG_NAME} が統括。連絡先 ${TEST_EMAIL} / 03-1234-5678 / 203.0.113.45`
    },
    company: {
      org_name: overrides.org_name ?? TEST_ORG_NAME,
      corporate_number: overrides.corporate_number ?? TEST_CORP_NUM,
      representative_title: "代表取締役",
      representative_name: "検証 太郎",
      hq_location: "東京都千代田区架空1-2-3",
      scope_unit_label: "a. 法人全体",
      security_executive_title: "代表取締役",
      security_executive_name: "検証 太郎",
      security_dept_name: "情報システム部",
      security_lead_name: "検証 次郎",
      dept_email: overrides.dept_email ?? TEST_EMAIL,
      last_inspection_date: overrides.last_inspection_date ?? isoToday,
      industry_coarse: overrides.industry_coarse ?? "MANUFACTURING",
      employee_band: overrides.employee_band ?? "21-50",
      region_block: overrides.region_block ?? "KINKI",
      pc_count_1: "25",
      router_maker: "YAMAHA",
      router_model: "RTX830",
      bcp_business_system: "受発注システム"
    },
    drillChecks: { d1: true }
  };

  const hash = computePayloadSha256(payload);
  return {
    schemaVersion: "scs-handoff/v1",
    packageType: "CERTIFICATION_HANDOFF",
    readyForCertification: overrides.readyForCertification ?? true,
    exportedAt: new Date().toISOString(),
    ruleDictionaryVersion: "SCS-400_v1.1_SCS-410_v1.0.1",
    payload,
    payloadSha256: overrides.tamperHash ? "0".repeat(64) : hash
  };
}

function buildJpegWithExifAndCom(opts?: { width?: number; height?: number; padBytes?: number; fillByte?: number }): Buffer {
  const width = opts?.width ?? 320;
  const height = opts?.height ?? 240;
  const soi = Buffer.from([0xff, 0xd8]);
  const app0 = Buffer.from([0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]);
  const exifPayload = Buffer.from("Exif\0\0GPS_LAT=35.6812,LON=139.7671_SECRET", "ascii");
  const app1Len = Buffer.alloc(2);
  app1Len.writeUInt16BE(exifPayload.length + 2, 0);
  const app1 = Buffer.concat([Buffer.from([0xff, 0xe1]), app1Len, exifPayload]);
  const comPayload = Buffer.from("SecretCameraOwnerComment", "ascii");
  const comLen = Buffer.alloc(2);
  comLen.writeUInt16BE(comPayload.length + 2, 0);
  const com = Buffer.concat([Buffer.from([0xff, 0xfe]), comLen, comPayload]);
  const sof = Buffer.alloc(13);
  sof[0] = 0xff; sof[1] = 0xc0; sof.writeUInt16BE(11, 2); sof[4] = 8;
  sof.writeUInt16BE(height, 5); sof.writeUInt16BE(width, 7); sof[9] = 1; sof[10] = 1; sof[11] = 0x11; sof[12] = 0;
  const sosHeader = Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00]);
  const scanData = Buffer.alloc(opts?.padBytes ?? 64, opts?.fillByte ?? 0x42);
  const eoi = Buffer.from([0xff, 0xd9]);
  return Buffer.concat([soi, app0, app1, com, sof, sosHeader, scanData, eoi]);
}

function makeDistinctEvidenceList() {
  return [
    { slot_id: "ev_mfa", jpeg_b64: buildJpegWithExifAndCom({ padBytes: 64, fillByte: 0x11 }).toString("base64"), redaction_count: 1, user_confirmed_no_pii: true },
    { slot_id: "ev_backup", jpeg_b64: buildJpegWithExifAndCom({ padBytes: 72, fillByte: 0x22 }).toString("base64"), redaction_count: 2, user_confirmed_no_pii: true },
    { slot_id: "ev_endpoint", jpeg_b64: buildJpegWithExifAndCom({ padBytes: 80, fillByte: 0x33 }).toString("base64"), redaction_count: 1, user_confirmed_no_pii: true }
  ];
}

const FOUR_CONSENTS = {
  truthfulness: true,
  nonWarranty: true,
  asyncFreeTerms: true,
  statisticalTelemetry: true
};

let server: http.Server;
let baseUrl = "";
let identityRepo: MemoryIdentityVaultRepo;
let blindRepo: MemoryBlindVaultRepo;
let telemetryRepo: MemoryTelemetryVaultRepo;
let turnstileStore: MemoryTurnstileStore;
let mockNow = new Date("2027-01-01T12:00:00.000Z");
let testScrubInject: string | undefined;

const validTokens = new Map<string, { uid: string; email: string; emailVerified: boolean }>([
  ["tok_valid_corp", { uid: "uid-corp-1", email: TEST_EMAIL, emailVerified: true }],
  ["tok_unverified", { uid: "uid-unv-1", email: TEST_EMAIL, emailVerified: false }],
  ["tok_gmail_test", { uid: "uid-gm-1", email: "user@gmail.com", emailVerified: true }],
  ["tok_disposable", { uid: "uid-dp-1", email: "user@mailinator.com", emailVerified: true }],
  ["tok_nomx_test1", { uid: "uid-nx-1", email: "user@no-mx-domain.invalid.jp", emailVerified: true }],
  ["tok_mismatch", { uid: "uid-mm-1", email: "other@another-company.co.jp", emailVerified: true }],
  ["tok_reviewer_ok", { uid: "uid-rev-1", email: TEST_REVIEWER_EMAIL, emailVerified: true }],
  ["tok_reviewer_no", { uid: "uid-rev-2", email: "intruder@example.com", emailVerified: true }]
]);

const validSubmitTs = new Set(Array.from({ length: 20 }, (_, i) => `ts_submit_${i + 1}`));
const validPickupTs = new Set(Array.from({ length: 10 }, (_, i) => `ts_pickup_${i + 1}`));

before(async () => {
  process.stdout.write = ((chunk: unknown, ...args: unknown[]) => {
    const text = String(chunk);
    capturedLogs += text;
    return origStdoutWrite(chunk as string, ...(args as []));
  }) as typeof process.stdout.write;

  identityRepo = new MemoryIdentityVaultRepo();
  identityRepo.addReviewer({
    email: TEST_REVIEWER_EMAIL,
    name: "中川 紘輔",
    expertId: "情報処理安全確保支援士（登録番号：第029779号）"
  });
  blindRepo = new MemoryBlindVaultRepo();
  telemetryRepo = new MemoryTelemetryVaultRepo();
  turnstileStore = new MemoryTurnstileStore();

  const publicDir = path.resolve(process.cwd(), "public");
  if (!fs.existsSync(publicDir)) fs.mkdirSync(publicDir, { recursive: true });

  server = createAppServer(
    {
      identityRepo,
      blindRepo,
      telemetryRepo,
      turnstileStore,
      turnstileSiteKey: "prod_site_key",
      turnstileSecretKey: "prod_secret_key",
      turnstileIsTestKey: false,
      turnstileFetcher: async (_url, init) => {
        const params = new URLSearchParams(init.body);
        const resp = params.get("response") ?? "";
        if (resp === "ts_wrong_action") return { ok: true, json: async () => ({ success: true, action: "wrong_action" }) };
        if (validSubmitTs.has(resp)) return { ok: true, json: async () => ({ success: true, action: "submit_case" }) };
        if (validPickupTs.has(resp)) return { ok: true, json: async () => ({ success: true, action: "pickup_redeem" }) };
        return { ok: true, json: async () => ({ success: false }) };
      },
      verifyIdToken: async (idToken: string) => {
        const hit = validTokens.get(idToken);
        if (!hit) throw new Error("invalid token");
        return hit;
      },
      mxResolver: async (domain: string) => (domain === "no-mx-domain.invalid.jp" ? [] : [{ exchange: `mail.${domain}`, priority: 10 }]),
      now: () => mockNow,
      publicFirebaseConfig: { projectId: "test-proj" },
      testScrubOptions: {
        get injectResidualForTest() {
          return testScrubInject;
        }
      }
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

test("1. Turnstile missing / invalid / action mismatch / replay all rejected with HTTP 403", async () => {
  const handoff = buildValidHandoff();
  const blindCaseId = generateBlindCaseId();
  const env = encryptIdentityWithPickupKey({ org_name: TEST_ORG_NAME, corporate_number: TEST_CORP_NUM }, crypto.randomBytes(32), blindCaseId);
  const evs = makeDistinctEvidenceList();

  const sendWithTs = (turnstileToken: unknown) =>
    fetch(`${baseUrl}/api/v1/cases/submit`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer tok_valid_corp", "X-Forwarded-For": "198.51.100.1" },
      body: JSON.stringify({ turnstileToken, blindCaseId, clientWrappedIdentity: env, consents: FOUR_CONSENTS, handoff, evidences: evs })
    });

  assert.equal((await sendWithTs("")).status, 403);
  assert.equal((await sendWithTs("ts_bad")).status, 403);
  assert.equal((await sendWithTs("ts_wrong_action")).status, 403);
  assert.equal((await sendWithTs("ts_submit_1")).status, 201);
  const replay = await sendWithTs("ts_submit_1");
  assert.equal(replay.status, 403);
  assert.equal(((await replay.json()) as { code: string }).code, "TURNSTILE_REPLAY");
});

test("2. Tampered, incomplete, prototype-polluted, and sample-org .scs-handoff.json rejected with HTTP 400", async () => {
  const postPreflight = (rawBody: string) =>
    fetch(`${baseUrl}/api/v1/handoff/preflight`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Forwarded-For": "198.51.100.2" },
      body: rawBody
    });

  assert.equal((await postPreflight(JSON.stringify(buildValidHandoff({ tamperHash: true })))).status, 400);
  assert.equal((await postPreflight(JSON.stringify(buildValidHandoff({ readyForCertification: false })))).status, 400);
  assert.equal((await postPreflight(JSON.stringify(buildValidHandoff({ omitCriterion: "1-2-1-1" })))).status, 400);
  assert.equal((await postPreflight(JSON.stringify(buildValidHandoff({ org_name: "株式会社サンプル製作所" })))).status, 400);
  assert.equal((await postPreflight(JSON.stringify(buildValidHandoff({ org_name: "〇〇株式会社" })))).status, 400);
  assert.equal((await postPreflight(`{"__proto__":{"admin":true},"schemaVersion":"scs-handoff/v1"}`)).status, 400);
  assert.equal((await postPreflight(JSON.stringify(buildValidHandoff()))).status, 200);
});

test("3. Firebase ID Token auth checks, free/disposable email, no-MX, domain mismatch, and missing 4th consent rejected", async () => {
  const handoff = buildValidHandoff();
  const blindCaseId = generateBlindCaseId();
  const env = encryptIdentityWithPickupKey({ org_name: TEST_ORG_NAME, corporate_number: TEST_CORP_NUM }, crypto.randomBytes(32), blindCaseId);
  const evs = makeDistinctEvidenceList();

  const sendWithAuth = (authHeader?: string, ts = "ts_submit_2", consents = FOUR_CONSENTS) =>
    fetch(`${baseUrl}/api/v1/cases/submit`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Forwarded-For": "198.51.100.3", ...(authHeader ? { Authorization: authHeader } : {}) },
      body: JSON.stringify({ turnstileToken: ts, blindCaseId, clientWrappedIdentity: env, consents, handoff, evidences: evs })
    });

  assert.equal((await sendWithAuth(undefined)).status, 401);
  assert.equal((await sendWithAuth("Bearer tok_unverified")).status, 401);
  assert.equal((await sendWithAuth("Bearer tok_gmail_test")).status, 400);
  assert.equal((await sendWithAuth("Bearer tok_disposable")).status, 400);
  assert.equal((await sendWithAuth("Bearer tok_nomx_test1")).status, 400);
  assert.equal((await sendWithAuth("Bearer tok_mismatch", "ts_submit_3")).status, 400);
  // Missing 4th statistical telemetry consent rejected
  assert.equal(
    (await sendWithAuth("Bearer tok_valid_corp", "ts_submit_4", { ...FOUR_CONSENTS, statisticalTelemetry: false })).status,
    400
  );
});

test("4. Rate limiting returns HTTP 429 on burst requests", async () => {
  let saw429 = false;
  for (let i = 0; i < 15; i++) {
    const res = await fetch(`${baseUrl}/api/v1/handoff/preflight`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Forwarded-For": "198.51.100.77" },
      body: JSON.stringify({})
    });
    if (res.status === 429) { saw429 = true; break; }
  }
  assert.equal(saw429, true);
});

test("5. One active case lock per corporate number and 24h cap of 2 enforced with HTTP 429", async () => {
  const handoff = buildValidHandoff();
  const evs = makeDistinctEvidenceList();

  const submitWith = (ts: string) => {
    const cid = generateBlindCaseId();
    const env = encryptIdentityWithPickupKey({ org_name: TEST_ORG_NAME, corporate_number: TEST_CORP_NUM }, crypto.randomBytes(32), cid);
    return fetch(`${baseUrl}/api/v1/cases/submit`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer tok_valid_corp", "X-Forwarded-For": "198.51.100.88" },
      body: JSON.stringify({ turnstileToken: ts, blindCaseId: cid, clientWrappedIdentity: env, consents: FOUR_CONSENTS, handoff, evidences: evs })
    });
  };

  const locked = await submitWith("ts_submit_5");
  assert.equal(locked.status, 429);
  assert.equal(((await locked.json()) as { code: string }).code, "ACTIVE_CASE_LOCKED");

  for (const rec of identityRepo.identities.values()) rec.active_case_lock_until = null;
  assert.equal((await submitWith("ts_submit_6")).status, 201);

  for (const rec of identityRepo.identities.values()) rec.active_case_lock_until = null;
  const third = await submitWith("ts_submit_7");
  assert.equal(third.status, 429);
  assert.equal(((await third.json()) as { code: string }).code, "DAILY_LIMIT_EXCEEDED");
});

test("6. Split-Vault contains ZERO join keys across Vault A and Vault B", () => {
  const blindIds = Array.from(blindRepo.cases.keys());
  const orgHashes = Array.from(identityRepo.identities.keys());
  for (const recA of identityRepo.identities.values()) {
    const s = JSON.stringify(recA);
    assert.ok(!s.includes("blind_case_id"));
    for (const bid of blindIds) assert.ok(!s.includes(bid));
  }
  for (const recB of blindRepo.cases.values()) {
    const s = JSON.stringify(recB);
    assert.ok(!s.includes(TEST_ORG_NAME));
    assert.ok(!s.includes(TEST_CORP_NUM));
    assert.ok(!s.includes(TEST_EMAIL));
    assert.ok(!s.includes("uid-corp-1"));
    for (const h of orgHashes) assert.ok(!s.includes(h));
    assert.match(recB.created_date_bucket, /^\d{4}-\d{2}-\d{2}$/);
  }
});

test("7. K_pickup envelope decrypts ONLY with matching K_pickup and exact AAD blind_case_id", () => {
  const cid = generateBlindCaseId();
  const kPickup = crypto.randomBytes(32);
  const identity = { org_name: TEST_ORG_NAME, corporate_number: TEST_CORP_NUM };
  const env = encryptIdentityWithPickupKey(identity, kPickup, cid);
  assert.deepEqual(decryptIdentityWithPickupKey(env, kPickup, cid), identity);
  assert.throws(() => decryptIdentityWithPickupKey(env, crypto.randomBytes(32), cid));
  assert.throws(() => decryptIdentityWithPickupKey(env, kPickup, generateBlindCaseId()));
  const ctBuf = Buffer.from(env.ciphertext_b64, "base64");
  ctBuf[0] ^= 0x01;
  assert.throws(() => decryptIdentityWithPickupKey({ ...env, ciphertext_b64: ctBuf.toString("base64") }, kPickup, cid));
});

test("8. 6-pass scrubber resists obfuscation and fails closed on Pass 6", async () => {
  const obfuscated =
    "株\u200B式会\u3000社テスト工業セキュリティ検証とｓｅｃｕｒｉｔｙ－ｌｅａｄ＠ｖｅｒｉｆｙ－ｃｏｒｐ．ｅｘａｍｐｌｅ．ｃｏ．ｊｐ、03 1234 5678、203.0.113.99 " +
    TEST_SECRET_NOTE;
  const okRes = await fetch(`${baseUrl}/api/v1/handoff/preflight`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Forwarded-For": "198.51.100.91" },
    body: JSON.stringify(buildValidHandoff({ customAnswers: { "1-2-1-1": obfuscated } }))
  });
  assert.equal(okRes.status, 200);
  const note = ((await okRes.json()) as { scrubbedPreview: { customAnswersScrubbed: Record<string, string> } }).scrubbedPreview.customAnswersScrubbed["1-2-1-1"];
  assert.ok(!note.includes("テスト工業セキュリティ検証"));
  assert.ok(!note.includes("verify-corp.example.co.jp"));
  assert.ok(!note.includes("203.0.113.99"));

  testScrubInject = `residual:${TEST_CORP_NUM}`;
  try {
    const leakRes = await fetch(`${baseUrl}/api/v1/handoff/preflight`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Forwarded-For": "198.51.100.92" },
      body: JSON.stringify(buildValidHandoff())
    });
    assert.equal(leakRes.status, 422);
    assert.equal(((await leakRes.json()) as { code: string }).code, "SCRUB_RESIDUAL_DETECTED");
  } finally {
    testScrubInject = undefined;
  }
});

test("9. JPEG sanitizer strips APP1/EXIF/GPS and COM segments and rejects PNG/SVG/>180KB", () => {
  const clean = sanitizeJpegBuffer(buildJpegWithExifAndCom());
  assert.ok(clean.strippedSegments >= 2);
  assert.ok(!clean.buffer.includes(Buffer.from("GPS_LAT", "ascii")));
  assert.ok(!clean.buffer.includes(Buffer.from("SecretCameraOwnerComment", "ascii")));
  assert.throws(() => sanitizeJpegBuffer(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])));
  assert.throws(() => sanitizeJpegBuffer(Buffer.from("<svg></svg>")));
  assert.throws(() => sanitizeJpegBuffer(buildJpegWithExifAndCom({ padBytes: JPEG_MAX_BYTES + 100 })));
});

test("10. Stage 1 deep linter rejects duplicate image hashes & tiny dummy images before locking Vault A", async () => {
  const sameJpeg = buildJpegWithExifAndCom().toString("base64");
  const dupEvs = [
    { slot_id: "ev_mfa", jpeg_b64: sameJpeg, redaction_count: 1, user_confirmed_no_pii: true },
    { slot_id: "ev_backup", jpeg_b64: sameJpeg, redaction_count: 1, user_confirmed_no_pii: true },
    { slot_id: "ev_endpoint", jpeg_b64: buildJpegWithExifAndCom({ padBytes: 99 }).toString("base64"), redaction_count: 1, user_confirmed_no_pii: true }
  ];
  const cid = generateBlindCaseId();
  const env = encryptIdentityWithPickupKey({ org_name: TEST_ORG_NAME, corporate_number: TEST_CORP_NUM }, crypto.randomBytes(32), cid);
  const res = await fetch(`${baseUrl}/api/v1/cases/submit`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer tok_valid_corp", "X-Forwarded-For": "198.51.100.11" },
    body: JSON.stringify({ turnstileToken: "ts_submit_8", blindCaseId: cid, clientWrappedIdentity: env, consents: FOUR_CONSENTS, handoff: buildValidHandoff(), evidences: dupEvs })
  });
  assert.equal(res.status, 422);
  const body = (await res.json()) as { code: string; deterministicAudit: { flags: string[] } };
  assert.equal(body.code, "STAGE1_LINTER_REJECTED");
  assert.ok(body.deterministicAudit.flags.includes("IMAGE_DUPLICATE_HASH"));
  assert.ok(telemetryRepo.events.some((e) => e.outcome === "AUTO_REJECTED" && e.stage1_flags.includes("IMAGE_DUPLICATE_HASH")));
});

test("11. Stage 2 monthly AI circuit breaker delegates under quota and falls back to Stage 1 (¥0) once capped", async () => {
  let aiCalls = 0;
  const breaker = new CircuitBreakerPreScorer({
    stage1: new DeterministicZeroCostPreScorer(),
    quotaStore: identityRepo,
    maxCallsPerMonth: 1,
    stage2Ai: {
      async score() {
        aiCalls += 1;
        return {
          mode: "STAGE_2_ZDR_MULTIMODAL_AI",
          score: 98,
          status: "QUEUED_HUMAN",
          lane: "FAST_TRACK",
          checks: [],
          flags: [],
          summaryLines: ["AI OK"],
          recommendedMinutesForHuman: 1
        };
      }
    }
  });
  const scrubbed = {
    env: { cloudSuite: "M365_BIZ_STANDARD", endpointOs: "WIN11_DEFENDER" },
    coarseProfile: { industry_coarse: "MANUFACTURING" as const, employee_band: "21-50" as const, region_block: "KINKI" as const },
    clusterAnswers: {},
    criterionDone: {},
    customAnswersScrubbed: {},
    drillChecks: {},
    lastInspectionDate: "2027-01-01",
    scopeDiagramSvgScrubbed: ""
  };
  const evs = [
    { slot_id: "ev_mfa" as const, byte_length: 1000, width: 320, height: 240, redaction_count: 1, user_confirmed_no_pii: true, stripped_segments: 0, sha256: "a" },
    { slot_id: "ev_backup" as const, byte_length: 1000, width: 320, height: 240, redaction_count: 1, user_confirmed_no_pii: true, stripped_segments: 0, sha256: "b" },
    { slot_id: "ev_endpoint" as const, byte_length: 1000, width: 320, height: 240, redaction_count: 1, user_confirmed_no_pii: true, stripped_segments: 0, sha256: "c" }
  ];

  const r1 = await breaker.score(scrubbed, evs, { applicableCount: 76, clearedCount: 76, naCount: 5, monthBucket: "2027-02" });
  const r2 = await breaker.score(scrubbed, evs, { applicableCount: 76, clearedCount: 76, naCount: 5, monthBucket: "2027-02" });
  assert.equal(aiCalls, 1);
  assert.equal(r1.mode, "STAGE_2_ZDR_MULTIMODAL_AI");
  assert.equal(r2.mode, "MODE_0_DETERMINISTIC_ZERO_COST");
  assert.ok(r2.flags.includes("CIRCUIT_BREAKER_FALLBACK_STAGE1"));
});

test("12. Hybrid Ed25519 + ML-DSA-65 PQC signature verifies cleanly and rejects any 1-bit tamper", () => {
  const kp = generateHybridSigningKeyPair();
  const pub = toPublicKeyBundle(kp);
  const signed = signCanonicalManifest({ blindCaseId: "CASE-TEST1234567890", score: 100 }, kp);
  assert.equal(verifyHybridAttestation(signed, pub).valid, true);

  // Tamper manifest
  const badManifest = { ...signed, manifest: { ...signed.manifest, score: 99 } };
  assert.equal(verifyHybridAttestation(badManifest, pub).valid, false);

  // Flip 1 bit in Ed25519 signature
  const edBuf = Buffer.from(signed.signature.ed25519SigB64, "base64");
  edBuf[0] ^= 0x01;
  assert.equal(verifyHybridAttestation({ ...signed, signature: { ...signed.signature, ed25519SigB64: edBuf.toString("base64") } }, pub).ed25519Valid, false);

  // Flip 1 bit in ML-DSA-65 signature
  const mlBuf = Buffer.from(signed.signature.mlDsa65SigB64, "base64");
  mlBuf[0] ^= 0x01;
  assert.equal(verifyHybridAttestation({ ...signed, signature: { ...signed.signature, mlDsa65SigB64: mlBuf.toString("base64") } }, pub).mlDsa65Valid, false);
});

test("13. Reviewer blind cockpit rejects non-allowlisted users and strips client_wrapped_identity", async () => {
  assert.equal((await fetch(`${baseUrl}/api/v1/reviewer/cases`, { headers: { Authorization: "Bearer tok_reviewer_no" } })).status, 403);
  const qRes = await fetch(`${baseUrl}/api/v1/reviewer/cases`, { headers: { Authorization: "Bearer tok_reviewer_ok" } });
  assert.equal(qRes.status, 200);
  const qBody = (await qRes.json()) as { queue: Array<{ blind_case_id: string }> };
  assert.ok(qBody.queue.length >= 1);

  const dRes = await fetch(`${baseUrl}/api/v1/reviewer/cases/${qBody.queue[0].blind_case_id}`, {
    headers: { Authorization: "Bearer tok_reviewer_ok" }
  });
  const dBody = (await dRes.json()) as { detail: { record: Record<string, unknown> } };
  assert.equal("client_wrapped_identity" in dBody.detail.record, false);
});

test("14. End-to-end: Approve -> Pickup signed 3-sheet XLSX + PQC verify -> Immediate Vault B purge -> Vault A unlock -> Vault C zero-PII telemetry", async () => {
  // Fresh corporate number for clean end-to-end lifecycle
  const corp2 = makeValidCorpNumber("888777666555");
  const kPickup = crypto.randomBytes(32);
  const kPickupB64Url = kPickup.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  const cid = generateBlindCaseId();
  const handoff = buildValidHandoff({ corporate_number: corp2 });
  const env = encryptIdentityWithPickupKey(
    { org_name: TEST_ORG_NAME, corporate_number: corp2, hq_location: "大阪府大阪市", representative_title: "代表取締役", representative_name: "検証 太郎" },
    kPickup,
    cid
  );

  const subRes = await fetch(`${baseUrl}/api/v1/cases/submit`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer tok_valid_corp", "X-Forwarded-For": "198.51.100.14" },
    body: JSON.stringify({ turnstileToken: "ts_submit_9", blindCaseId: cid, clientWrappedIdentity: env, consents: FOUR_CONSENTS, handoff, evidences: makeDistinctEvidenceList() })
  });
  assert.equal(subRes.status, 201);

  // Reviewer approves -> signs with Hybrid Ed25519 + ML-DSA-65
  const decRes = await fetch(`${baseUrl}/api/v1/reviewer/cases/${cid}/decide`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer tok_reviewer_ok" },
    body: JSON.stringify({ decision: "APPROVE" })
  });
  assert.equal(decRes.status, 200);

  // Pickup with valid K_pickup -> returns signed XLSX + attestation, purges Vault B, unlocks Vault A, records Vault C
  const redRes = await fetch(`${baseUrl}/api/v1/pickup/${cid}/redeem`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ turnstileToken: "ts_pickup_1", kPickupB64Url })
  });
  assert.equal(redRes.status, 200);
  const redBody = (await redRes.json()) as { xlsxBase64: string; attestation: Record<string, unknown>; purged: boolean };
  assert.equal(redBody.purged, true);
  assert.equal(Buffer.from(redBody.xlsxBase64, "base64").subarray(0, 2).toString("ascii"), "PK");

  // Vault B MUST be completely purged (case & evidences gone)
  assert.equal(blindRepo.cases.has(cid), false);
  for (const evKey of blindRepo.evidences.keys()) {
    assert.ok(!evKey.startsWith(`${cid}_`));
  }

  // Vault A lock for corp2 MUST be released (null)
  const pepper = await identityRepo.getOrCreateCorpPepper();
  const orgHash2 = crypto.createHmac("sha256", pepper).update(corp2).digest("hex");
  assert.equal(identityRepo.identities.get(orgHash2)?.active_case_lock_until, null);

  // Public /api/v1/crypto/verify validates the hybrid attestation
  const verRes = await fetch(`${baseUrl}/api/v1/crypto/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ attestation: redBody.attestation })
  });
  assert.equal(((await verRes.json()) as { verification: { valid: boolean } }).verification.valid, true);

  // Vault C telemetry contains ONLY ASCII non-identifying enum stats
  const approvedEv = telemetryRepo.events.find((e) => e.outcome === "APPROVED");
  assert.ok(approvedEv);
  const tStr = JSON.stringify(approvedEv);
  assert.ok(!/[^\x20-\x7E]/.test(tStr));
  assert.ok(!tStr.includes(corp2) && !tStr.includes(cid));
});

test("15. Reviewer reject immediately deletes Vault B images; ack-reject purges case and unlocks Vault A", async () => {
  const corp3 = makeValidCorpNumber("777666555444");
  const kPickup = crypto.randomBytes(32);
  const kPickupB64Url = kPickup.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  const cid = generateBlindCaseId();
  const env = encryptIdentityWithPickupKey({ org_name: TEST_ORG_NAME, corporate_number: corp3 }, kPickup, cid);

  assert.equal(
    (
      await fetch(`${baseUrl}/api/v1/cases/submit`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer tok_valid_corp", "X-Forwarded-For": "198.51.100.15" },
        body: JSON.stringify({ turnstileToken: "ts_submit_10", blindCaseId: cid, clientWrappedIdentity: env, consents: FOUR_CONSENTS, handoff: buildValidHandoff({ corporate_number: corp3 }), evidences: makeDistinctEvidenceList() })
      })
    ).status,
    201
  );

  // Reject -> evidences deleted immediately
  const rejRes = await fetch(`${baseUrl}/api/v1/reviewer/cases/${cid}/decide`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer tok_reviewer_ok" },
    body: JSON.stringify({ decision: "REJECT", rejectionCodes: ["MFA_EVIDENCE_UNCLEAR"] })
  });
  assert.equal(rejRes.status, 200);
  for (const evKey of blindRepo.evidences.keys()) assert.ok(!evKey.startsWith(`${cid}_`));

  // Ack-reject with K_pickup purges case and releases Vault A lock
  const ackRes = await fetch(`${baseUrl}/api/v1/pickup/${cid}/ack-reject`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ turnstileToken: "ts_pickup_2", kPickupB64Url })
  });
  assert.equal(ackRes.status, 200);
  assert.equal(blindRepo.cases.has(cid), false);
  const pepper = await identityRepo.getOrCreateCorpPepper();
  const orgHash3 = crypto.createHmac("sha256", pepper).update(corp3).digest("hex");
  assert.equal(identityRepo.identities.get(orgHash3)?.active_case_lock_until, null);
});

test("16. Zero sensitive plaintext appears in structured server logs", () => {
  assert.ok(capturedLogs.length > 0);
  assert.ok(!capturedLogs.includes(TEST_CORP_NUM));
  assert.ok(!capturedLogs.includes(TEST_ORG_NAME));
  assert.ok(!capturedLogs.includes(TEST_EMAIL));
  assert.ok(!capturedLogs.includes(TEST_REVIEWER_EMAIL));
  assert.ok(!capturedLogs.includes(TEST_SECRET_NOTE));
  assert.ok(!capturedLogs.includes("tok_valid_corp"));
  assert.ok(!capturedLogs.includes("tok_reviewer_ok"));
});

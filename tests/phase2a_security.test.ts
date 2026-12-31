import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { calcCorpNumCheckDigit } from "../src/domain/corpAndEmail";
import { computePayloadSha256, getOfficialRuleIds } from "../src/domain/handoffValidator";
import { JPEG_MAX_BYTES, sanitizeJpegBuffer } from "../src/domain/jpegSanitizer";
import {
  decryptIdentityWithPickupKey,
  encryptIdentityWithPickupKey,
  generateBlindCaseId
} from "../src/domain/pickupCrypto";
import { MemoryBlindVaultRepo, MemoryIdentityVaultRepo, MemoryTurnstileStore } from "../src/repositories/memory";
import { createAppServer } from "../src/server";
import type http from "node:http";

// Capture stdout across all tests for Test #10 (zero sensitive plaintext leakage)
let capturedLogs = "";
const origStdoutWrite = process.stdout.write.bind(process.stdout);

function makeValidCorpNumber(base12: string): string {
  return String(calcCorpNumCheckDigit(base12)) + base12;
}

const TEST_CORP_NUM = makeValidCorpNumber("912345678901");
const TEST_ORG_NAME = "株式会社テスト工業セキュリティ検証";
const TEST_EMAIL = "security-lead@verify-corp.example.co.jp";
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

/**
 * Constructs a minimal valid JPEG containing APP1 (EXIF/GPS) and COM segments.
 */
function buildJpegWithExifAndCom(opts?: { width?: number; height?: number; padBytes?: number }): Buffer {
  const width = opts?.width ?? 320;
  const height = opts?.height ?? 240;
  const soi = Buffer.from([0xff, 0xd8]);
  // APP0 JFIF
  const app0 = Buffer.from([0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]);
  // APP1 EXIF/GPS dummy payload
  const exifPayload = Buffer.from("Exif\0\0GPS_LAT=35.6812,LON=139.7671_SECRET", "ascii");
  const app1Len = Buffer.alloc(2);
  app1Len.writeUInt16BE(exifPayload.length + 2, 0);
  const app1 = Buffer.concat([Buffer.from([0xff, 0xe1]), app1Len, exifPayload]);
  // COM comment dummy payload
  const comPayload = Buffer.from("SecretCameraOwnerComment", "ascii");
  const comLen = Buffer.alloc(2);
  comLen.writeUInt16BE(comPayload.length + 2, 0);
  const com = Buffer.concat([Buffer.from([0xff, 0xfe]), comLen, comPayload]);
  // SOF0 baseline header
  const sof = Buffer.alloc(13);
  sof[0] = 0xff; sof[1] = 0xc0; sof.writeUInt16BE(11, 2); sof[4] = 8;
  sof.writeUInt16BE(height, 5); sof.writeUInt16BE(width, 7); sof[9] = 1; sof[10] = 1; sof[11] = 0x11; sof[12] = 0;
  // SOS + scan data + EOI
  const sosHeader = Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00]);
  const scanData = Buffer.alloc(opts?.padBytes ?? 64, 0x42);
  const eoi = Buffer.from([0xff, 0xd9]);
  return Buffer.concat([soi, app0, app1, com, sof, sosHeader, scanData, eoi]);
}

let server: http.Server;
let baseUrl = "";
let identityRepo: MemoryIdentityVaultRepo;
let blindRepo: MemoryBlindVaultRepo;
let turnstileStore: MemoryTurnstileStore;
let mockNow = new Date("2026-12-31T12:00:00.000Z");
let testScrubInject: string | undefined;

const validTokens = new Map<string, { uid: string; email: string; emailVerified: boolean }>([
  ["tok_valid_corp", { uid: "uid-corp-1", email: TEST_EMAIL, emailVerified: true }],
  ["tok_unverified", { uid: "uid-unv-1", email: TEST_EMAIL, emailVerified: false }],
  ["tok_gmail_test", { uid: "uid-gm-1", email: "user@gmail.com", emailVerified: true }],
  ["tok_disposable", { uid: "uid-dp-1", email: "user@mailinator.com", emailVerified: true }],
  ["tok_nomx_test1", { uid: "uid-nx-1", email: "user@no-mx-domain.invalid.jp", emailVerified: true }],
  ["tok_mismatch", { uid: "uid-mm-1", email: "other@another-company.co.jp", emailVerified: true }],
  ["tok_corp2_test", { uid: "uid-corp-2", email: "sec@second-corp.example.co.jp", emailVerified: true }]
]);

const validTurnstileTokens = new Set(["ts_ok_1", "ts_ok_2", "ts_ok_3", "ts_ok_4", "ts_ok_5", "ts_ok_6", "ts_ok_7"]);

function makeEvidenceList(jpegBuf: Buffer) {
  const b64 = jpegBuf.toString("base64");
  return [
    { slot_id: "ev_mfa", jpeg_b64: b64, redaction_count: 1, user_confirmed_no_pii: true },
    { slot_id: "ev_backup", jpeg_b64: b64, redaction_count: 2, user_confirmed_no_pii: true },
    { slot_id: "ev_endpoint", jpeg_b64: b64, redaction_count: 1, user_confirmed_no_pii: true }
  ];
}

before(async () => {
  process.stdout.write = ((chunk: unknown, ...args: unknown[]) => {
    const text = String(chunk);
    capturedLogs += text;
    return origStdoutWrite(chunk as string, ...(args as []));
  }) as typeof process.stdout.write;

  identityRepo = new MemoryIdentityVaultRepo();
  blindRepo = new MemoryBlindVaultRepo();
  turnstileStore = new MemoryTurnstileStore();

  const publicDir = path.resolve(process.cwd(), "public");
  if (!fs.existsSync(publicDir)) fs.mkdirSync(publicDir, { recursive: true });

  server = createAppServer(
    {
      identityRepo,
      blindRepo,
      turnstileStore,
      turnstileSiteKey: "prod_site_key",
      turnstileSecretKey: "prod_secret_key",
      turnstileIsTestKey: false,
      turnstileFetcher: async (_url, init) => {
        const params = new URLSearchParams(init.body);
        const resp = params.get("response") ?? "";
        if (resp === "ts_wrong_action") {
          return { ok: true, json: async () => ({ success: true, action: "wrong_action" }) };
        }
        if (validTurnstileTokens.has(resp)) {
          return { ok: true, json: async () => ({ success: true, action: "submit_case" }) };
        }
        return { ok: true, json: async () => ({ success: false, "error-codes": ["invalid-input-response"] }) };
      },
      verifyIdToken: async (idToken: string) => {
        const hit = validTokens.get(idToken);
        if (!hit) throw new Error("invalid token");
        return hit;
      },
      mxResolver: async (domain: string) => {
        if (domain === "no-mx-domain.invalid.jp") return [];
        return [{ exchange: `mail.${domain}`, priority: 10 }];
      },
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

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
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
  const kPickup = crypto.randomBytes(32);
  const env = encryptIdentityWithPickupKey({ org_name: TEST_ORG_NAME }, kPickup, blindCaseId);
  const evs = makeEvidenceList(buildJpegWithExifAndCom());

  const sendWithTs = (turnstileToken: unknown) =>
    fetch(`${baseUrl}/api/v1/cases/submit`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer tok_valid_corp" },
      body: JSON.stringify({
        turnstileToken,
        blindCaseId,
        clientWrappedIdentity: env,
        consents: { truthfulness: true, nonWarranty: true, asyncFreeTerms: true },
        handoff,
        evidences: evs
      })
    });

  assert.equal((await sendWithTs("")).status, 403);
  assert.equal((await sendWithTs("ts_bad")).status, 403);
  assert.equal((await sendWithTs("ts_wrong_action")).status, 403);

  // First use succeeds (consumes ts_ok_1)
  const first = await sendWithTs("ts_ok_1");
  assert.equal(first.status, 201);

  // Second use with same token MUST be rejected with 403 TURNSTILE_REPLAY
  const replay = await sendWithTs("ts_ok_1");
  assert.equal(replay.status, 403);
  const replayBody = (await replay.json()) as { code: string };
  assert.equal(replayBody.code, "TURNSTILE_REPLAY");
});

test("2. Tampered, incomplete, prototype-polluted, and sample-org .scs-handoff.json rejected with HTTP 400", async () => {
  const postPreflight = (rawBody: string) =>
    fetch(`${baseUrl}/api/v1/handoff/preflight`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: rawBody
    });

  assert.equal((await postPreflight(JSON.stringify(buildValidHandoff({ tamperHash: true })))).status, 400);
  assert.equal((await postPreflight(JSON.stringify(buildValidHandoff({ readyForCertification: false })))).status, 400);
  assert.equal((await postPreflight(JSON.stringify(buildValidHandoff({ omitCriterion: "1-2-1-1" })))).status, 400);
  assert.equal((await postPreflight(JSON.stringify(buildValidHandoff({ org_name: "株式会社サンプル製作所" })))).status, 400);
  assert.equal((await postPreflight(JSON.stringify(buildValidHandoff({ org_name: "〇〇株式会社" })))).status, 400);

  const polluted = `{"__proto__":{"admin":true},"schemaVersion":"scs-handoff/v1"}`;
  assert.equal((await postPreflight(polluted)).status, 400);

  // Valid preflight returns 200
  const ok = await postPreflight(JSON.stringify(buildValidHandoff()));
  assert.equal(ok.status, 200);
});

test("3. Firebase ID Token auth checks, free/disposable email, no-MX, and domain mismatch rejected", async () => {
  const handoff = buildValidHandoff();
  const blindCaseId = generateBlindCaseId();
  const env = encryptIdentityWithPickupKey({ org_name: TEST_ORG_NAME }, crypto.randomBytes(32), blindCaseId);
  const evs = makeEvidenceList(buildJpegWithExifAndCom());

  const sendWithAuth = (authHeader?: string, ts = "ts_ok_2") =>
    fetch(`${baseUrl}/api/v1/cases/submit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-For": "198.51.100.33",
        ...(authHeader ? { Authorization: authHeader } : {})
      },
      body: JSON.stringify({
        turnstileToken: ts,
        blindCaseId,
        clientWrappedIdentity: env,
        consents: { truthfulness: true, nonWarranty: true, asyncFreeTerms: true },
        handoff,
        evidences: evs
      })
    });

  assert.equal((await sendWithAuth(undefined)).status, 401);
  assert.equal((await sendWithAuth("Bearer tok_unverified")).status, 401);
  assert.equal((await sendWithAuth("Bearer tok_gmail_test")).status, 400);
  assert.equal((await sendWithAuth("Bearer tok_disposable")).status, 400);
  assert.equal((await sendWithAuth("Bearer tok_nomx_test1")).status, 400);
  assert.equal((await sendWithAuth("Bearer tok_mismatch", "ts_ok_6")).status, 400);
});

test("4. Rate limiting returns HTTP 429 on burst requests", async () => {
  let saw429 = false;
  for (let i = 0; i < 15; i++) {
    const res = await fetch(`${baseUrl}/api/v1/handoff/preflight`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Forwarded-For": "198.51.100.77" },
      body: JSON.stringify({})
    });
    if (res.status === 429) {
      saw429 = true;
      break;
    }
  }
  assert.equal(saw429, true);
});

test("5. One active case lock per corporate number and 24h cap of 2 enforced with HTTP 429", async () => {
  const handoff = buildValidHandoff();
  const evs = makeEvidenceList(buildJpegWithExifAndCom());

  const submitWith = (ts: string) => {
    const cid = generateBlindCaseId();
    const env = encryptIdentityWithPickupKey({ org_name: TEST_ORG_NAME }, crypto.randomBytes(32), cid);
    return fetch(`${baseUrl}/api/v1/cases/submit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer tok_valid_corp",
        "X-Forwarded-For": "198.51.100.88"
      },
      body: JSON.stringify({
        turnstileToken: ts,
        blindCaseId: cid,
        clientWrappedIdentity: env,
        consents: { truthfulness: true, nonWarranty: true, asyncFreeTerms: true },
        handoff,
        evidences: evs
      })
    });
  };

  // Already locked from Test #1 -> ACTIVE_CASE_LOCKED
  const locked = await submitWith("ts_ok_3");
  assert.equal(locked.status, 429);
  assert.equal(((await locked.json()) as { code: string }).code, "ACTIVE_CASE_LOCKED");

  // Simulate lock release within same 24h window -> 2nd submission OK
  for (const rec of identityRepo.identities.values()) rec.active_case_lock_until = null;
  const second = await submitWith("ts_ok_4");
  assert.equal(second.status, 201);

  // Release lock again within same 24h window -> 3rd submission DAILY_LIMIT_EXCEEDED
  for (const rec of identityRepo.identities.values()) rec.active_case_lock_until = null;
  const third = await submitWith("ts_ok_5");
  assert.equal(third.status, 429);
  assert.equal(((await third.json()) as { code: string }).code, "DAILY_LIMIT_EXCEEDED");
});

test("6. Split-Vault contains ZERO join keys across Vault A and Vault B", async () => {
  assert.ok(identityRepo.identities.size > 0);
  assert.ok(blindRepo.cases.size > 0);

  const blindIds = Array.from(blindRepo.cases.keys());
  const orgHashes = Array.from(identityRepo.identities.keys());

  for (const recA of identityRepo.identities.values()) {
    const serializedA = JSON.stringify(recA);
    assert.ok(!serializedA.includes("blind_case_id"));
    for (const bid of blindIds) {
      assert.ok(!serializedA.includes(bid), "Vault A leaked blind_case_id");
    }
    assert.ok(!serializedA.includes("criterionDone"));
    assert.ok(!serializedA.includes("scrubbed_payload"));
  }

  for (const recB of blindRepo.cases.values()) {
    const serializedB = JSON.stringify(recB);
    assert.ok(!serializedB.includes(TEST_ORG_NAME), "Vault B leaked org_name");
    assert.ok(!serializedB.includes(TEST_CORP_NUM), "Vault B leaked corporate_number");
    assert.ok(!serializedB.includes(TEST_EMAIL), "Vault B leaked verified_email");
    assert.ok(!serializedB.includes("uid-corp-1"), "Vault B leaked submitter_uid");
    assert.ok(!serializedB.includes("verify-corp.example.co.jp"), "Vault B leaked corporate domain");
    for (const h of orgHashes) {
      assert.ok(!serializedB.includes(h), "Vault B leaked org_hash");
    }
    // Date-bucket only (no HH:mm:ss timestamp correlation)
    assert.match(recB.created_date_bucket, /^\d{4}-\d{2}-\d{2}$/);
  }
});

test("7. K_pickup envelope decrypts ONLY with matching K_pickup and exact AAD blind_case_id", () => {
  const cid = generateBlindCaseId();
  const wrongCid = generateBlindCaseId();
  const kPickup = crypto.randomBytes(32);
  const wrongKey = crypto.randomBytes(32);
  const identity = { org_name: TEST_ORG_NAME, corporate_number: TEST_CORP_NUM };

  const env = encryptIdentityWithPickupKey(identity, kPickup, cid);
  const decoded = decryptIdentityWithPickupKey(env, kPickup, cid);
  assert.deepEqual(decoded, identity);

  assert.throws(() => decryptIdentityWithPickupKey(env, wrongKey, cid));
  assert.throws(() => decryptIdentityWithPickupKey(env, kPickup, wrongCid));

  // Flip 1 bit in ciphertext
  const ctBuf = Buffer.from(env.ciphertext_b64, "base64");
  ctBuf[0] ^= 0x01;
  assert.throws(() =>
    decryptIdentityWithPickupKey({ ...env, ciphertext_b64: ctBuf.toString("base64") }, kPickup, cid)
  );
});

test("8. 6-pass scrubber resists full-width/space/zero-width obfuscation and fails closed on Pass 6", async () => {
  const obfuscated =
    "株\u200B式会\u3000社テスト工業セキュリティ検証とｓｅｃｕｒｉｔｙ－ｌｅａｄ＠ｖｅｒｉｆｙ－ｃｏｒｐ．ｅｘａｍｐｌｅ．ｃｏ．ｊｐ、03 1234 5678、203.0.113.99 " +
    TEST_SECRET_NOTE;
  const handoff = buildValidHandoff({
    customAnswers: { "1-2-1-1": obfuscated }
  });

  const okRes = await fetch(`${baseUrl}/api/v1/handoff/preflight`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Forwarded-For": "198.51.100.91" },
    body: JSON.stringify(handoff)
  });
  assert.equal(okRes.status, 200);
  const okData = (await okRes.json()) as { scrubbedPreview: { customAnswersScrubbed: Record<string, string> } };
  const scrubbedNote = okData.scrubbedPreview.customAnswersScrubbed["1-2-1-1"];
  assert.ok(!scrubbedNote.includes("テスト工業セキュリティ検証"));
  assert.ok(!scrubbedNote.includes("verify-corp.example.co.jp"));
  assert.ok(!scrubbedNote.includes("203.0.113.99"));
  assert.ok(!scrubbedNote.includes("03 1234 5678"));
  assert.ok(scrubbedNote.includes("[IPアドレス]"));
  assert.ok(scrubbedNote.includes("[メールアドレス]"));

  // Force Pass 6 residual leak detection -> HTTP 422 SCRUB_RESIDUAL_DETECTED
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
  const dirty = buildJpegWithExifAndCom();
  assert.ok(dirty.includes(Buffer.from("GPS_LAT", "ascii")));
  assert.ok(dirty.includes(Buffer.from("SecretCameraOwnerComment", "ascii")));

  const clean = sanitizeJpegBuffer(dirty);
  assert.ok(clean.strippedSegments >= 2);
  assert.ok(!clean.buffer.includes(Buffer.from("GPS_LAT", "ascii")));
  assert.ok(!clean.buffer.includes(Buffer.from("Exif", "ascii")));
  assert.ok(!clean.buffer.includes(Buffer.from("SecretCameraOwnerComment", "ascii")));

  // Reject PNG
  const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.throws(() => sanitizeJpegBuffer(png));
  // Reject SVG
  assert.throws(() => sanitizeJpegBuffer(Buffer.from("<svg xmlns='http://www.w3.org/2000/svg'></svg>")));
  // Reject > 180KB
  assert.throws(() => sanitizeJpegBuffer(buildJpegWithExifAndCom({ padBytes: JPEG_MAX_BYTES + 100 })));
});

test("10. Zero sensitive plaintext appears in structured server logs", () => {
  assert.ok(capturedLogs.length > 0, "Expected structured logs to be emitted");
  assert.ok(!capturedLogs.includes(TEST_CORP_NUM), "Log leaked corporate_number");
  assert.ok(!capturedLogs.includes(TEST_ORG_NAME), "Log leaked org_name");
  assert.ok(!capturedLogs.includes(TEST_EMAIL), "Log leaked verified_email");
  assert.ok(!capturedLogs.includes(TEST_SECRET_NOTE), "Log leaked customAnswers plaintext");
  assert.ok(!capturedLogs.includes("tok_valid_corp"), "Log leaked bearer token");
});

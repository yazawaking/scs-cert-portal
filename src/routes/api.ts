import crypto from "node:crypto";
import { IncomingMessage, ServerResponse } from "node:http";
import {
  extractEmailDomain,
  isBlockedEmailDomain,
  MxResolver,
  normalizeCorporateNumber,
  verifyDomainHasMx
} from "../domain/corpAndEmail";
import {
  CircuitBreakerPreScorer,
  DeterministicZeroCostPreScorer,
  EvidenceAuditSummary,
  PreScorerPort
} from "../domain/deterministicScorer";
import {
  DomainHttpError,
  parseJsonRejectingPollution,
  validateHandoffPackage
} from "../domain/handoffValidator";
import {
  HybridSignedManifest,
  signCanonicalManifest,
  toPublicKeyBundle,
  verifyHybridAttestation
} from "../domain/hybridPqcSigner";
import { sanitizeJpegBuffer } from "../domain/jpegSanitizer";
import { logSafeEvent } from "../domain/logger";
import {
  decryptIdentityWithPickupKey,
  isValidBlindCaseId,
  validateWrappedEnvelope
} from "../domain/pickupCrypto";
import { scrubPayloadForBlindVault, ScrubOptions } from "../domain/scrubber";
import { buildAnonymousTelemetryEvent, REJECTION_REASON_PRESETS } from "../domain/telemetryExtractor";
import {
  TurnstileHttpFetcher,
  TurnstileStore,
  verifyAndConsumeTurnstile
} from "../domain/turnstile";
import { buildSignedOfficialXlsxInRam } from "../domain/xlsxSigner";
import {
  BlindEvidenceDoc,
  BlindEvidenceMeta,
  BlindVaultRepository,
  EvidenceSlotId,
  IdentityVaultRepository,
  ReviewerApprovalManifest,
  ReviewerProfile,
  TelemetryVaultRepository
} from "../repositories/types";

export interface VerifiedAuthIdentity {
  uid: string;
  email: string;
  emailVerified: boolean;
}

export type AuthTokenVerifier = (idToken: string) => Promise<VerifiedAuthIdentity>;

export interface AppDependencies {
  identityRepo: IdentityVaultRepository;
  blindRepo: BlindVaultRepository;
  telemetryRepo: TelemetryVaultRepository;
  turnstileStore: TurnstileStore;
  turnstileSiteKey: string;
  turnstileSecretKey: string;
  turnstileIsTestKey: boolean;
  turnstileFetcher?: TurnstileHttpFetcher;
  verifyIdToken: AuthTokenVerifier;
  mxResolver?: MxResolver;
  preScorer?: PreScorerPort;
  now?: () => Date;
  publicFirebaseConfig: Record<string, unknown>;
  /** Test-only hook for exercising Pass 6 residual detection. */
  testScrubOptions?: ScrubOptions;
}

const MAX_PREFLIGHT_BYTES = 512 * 1024;
const MAX_SUBMIT_BYTES = 2 * 1024 * 1024;
const MAX_SMALL_JSON_BYTES = 128 * 1024;
const ALLOWED_SLOTS = new Set<EvidenceSlotId>(["ev_mfa", "ev_backup", "ev_endpoint", "ev_router"]);
const REQUIRED_SLOTS: ReadonlyArray<EvidenceSlotId> = ["ev_mfa", "ev_backup", "ev_endpoint"];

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

function getClientIpKey(req: IncomingMessage): string {
  const xff = req.headers["x-forwarded-for"];
  const raw = typeof xff === "string" ? xff.split(",")[0].trim() : req.socket.remoteAddress ?? "unknown";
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
        reject(new DomainHttpError(413, "PAYLOAD_TOO_LARGE", "リクエストサイズが上限を超えています。"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", () => reject(new DomainHttpError(400, "READ_ERROR", "リクエストの読み込みに失敗しました。")));
  });
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  });
  res.end(payload);
}

function parseJsonObjectSafely(rawText: string, maxBytes: number): Record<string, unknown> {
  if (rawText.length > maxBytes) {
    throw new DomainHttpError(413, "PAYLOAD_TOO_LARGE", "リクエストサイズが上限を超えています。");
  }
  try {
    const parsed = JSON.parse(rawText, (key, value) => {
      if (key === "__proto__" || key === "constructor" || key === "prototype") {
        throw new DomainHttpError(400, "PROTOTYPE_POLLUTION_BLOCKED", "不正なプロパティ名が含まれています。");
      }
      return value;
    });
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new DomainHttpError(400, "INVALID_JSON", "JSONオブジェクト形式が必要です。");
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof DomainHttpError) throw err;
    throw new DomainHttpError(400, "INVALID_JSON", "JSONの解析に失敗しました。");
  }
}

function extractBearerToken(req: IncomingMessage): string {
  const authHeader = req.headers.authorization;
  if (typeof authHeader !== "string" || !authHeader.startsWith("Bearer ")) {
    throw new DomainHttpError(401, "AUTH_REQUIRED", "Googleアカウントでのサインインが必要です。");
  }
  const token = authHeader.slice(7).trim();
  if (token.length < 10) {
    throw new DomainHttpError(401, "AUTH_REQUIRED", "認証トークンが無効です。");
  }
  return token;
}

function decodePickupKey(kPickupB64Url: unknown): Buffer {
  if (typeof kPickupB64Url !== "string" || kPickupB64Url.trim().length < 40) {
    throw new DomainHttpError(400, "INVALID_PICKUP_KEY", "受取鍵（K_pickup）の形式が不正です。");
  }
  const normalized = kPickupB64Url.trim().replace(/-/g, "+").replace(/_/g, "/");
  const buf = Buffer.from(normalized, "base64");
  if (buf.length !== 32) {
    throw new DomainHttpError(400, "INVALID_PICKUP_KEY", "受取鍵（K_pickup）は32バイトである必要があります。");
  }
  return buf;
}

export function createApiHandler(deps: AppDependencies) {
  const limiter = new SlidingRateLimiter();
  const stage1 = new DeterministicZeroCostPreScorer();
  const preScorer: PreScorerPort =
    deps.preScorer ??
    new CircuitBreakerPreScorer({
      stage1,
      quotaStore: deps.identityRepo,
      maxCallsPerMonth: 1000
    });
  const getNow = deps.now ?? (() => new Date());

  async function resolveTurnstileRuntime() {
    const dbCfg = await deps.identityRepo.getTurnstileRuntimeConfig().catch(() => null);
    if (dbCfg) return dbCfg;
    return {
      siteKey: deps.turnstileSiteKey,
      secretKey: deps.turnstileSecretKey,
      isTestKey: deps.turnstileIsTestKey
    };
  }

  async function authenticateReviewer(req: IncomingMessage): Promise<ReviewerProfile> {
    const bearer = extractBearerToken(req);
    let user: VerifiedAuthIdentity;
    try {
      user = await deps.verifyIdToken(bearer);
    } catch {
      throw new DomainHttpError(401, "INVALID_AUTH_TOKEN", "認証トークンの検証に失敗しました。");
    }
    if (!user || !user.uid || !user.email || user.emailVerified !== true) {
      throw new DomainHttpError(401, "EMAIL_NOT_VERIFIED", "確認済みのGoogleアカウントでサインインしてください。");
    }
    const profile = await deps.identityRepo.getReviewerProfileIfAllowed(user.email);
    if (!profile) {
      throw new DomainHttpError(403, "REVIEWER_FORBIDDEN", "登録セキスペ確認員リストに登録されていないアカウントです。");
    }
    return profile;
  }

  return async function handleApiRequest(req: IncomingMessage, res: ServerResponse, pathname: string): Promise<boolean> {
    if (!pathname.startsWith("/api/v1/")) return false;
    const method = req.method ?? "GET";
    const ipKey = getClientIpKey(req);
    const now = getNow();
    const startMs = Date.now();

    try {
      // GET /api/v1/health
      if (method === "GET" && pathname === "/api/v1/health") {
        sendJson(res, 200, {
          status: "ok",
          version: "0.2.0-v2.1",
          scorerMode: "MODE_0_DETERMINISTIC_ZERO_COST",
          signatureAlgorithm: "HYBRID-ED25519-ML-DSA-65"
        });
        return true;
      }

      // GET /api/v1/config (strictly public config only, zero secrets)
      if (method === "GET" && pathname === "/api/v1/config") {
        const ts = await resolveTurnstileRuntime();
        sendJson(res, 200, {
          firebase: deps.publicFirebaseConfig,
          turnstileSiteKey: ts.siteKey,
          turnstileIsTestKey: ts.isTestKey,
          scorerMode: "MODE_0_DETERMINISTIC_ZERO_COST",
          signatureAlgorithm: "HYBRID-ED25519-ML-DSA-65",
          product1Url: "https://yazawaking.github.io/scs-commons/",
          rejectionPresets: REJECTION_REASON_PRESETS
        });
        return true;
      }

      // GET /api/v1/crypto/public-keys (public PQC + Ed25519 key bundle)
      if (method === "GET" && pathname === "/api/v1/crypto/public-keys") {
        const keys = await deps.identityRepo.getOrCreateHybridSigningKeys();
        sendJson(res, 200, {
          ok: true,
          publicKey: toPublicKeyBundle(keys),
          verifyGuide: "Verify BOTH Ed25519 and ML-DSA-65 (NIST FIPS 204) signatures over canonical sorted-key JSON manifest."
        });
        return true;
      }

      // POST /api/v1/crypto/verify
      if (method === "POST" && pathname === "/api/v1/crypto/verify") {
        if (!limiter.checkAndRecord(`verify:${ipKey}`, 20, 60_000, now.getTime())) {
          throw new DomainHttpError(429, "RATE_LIMITED", "検証リクエスト上限に達しました。1分後に再度お試しください。");
        }
        const raw = await readBodyWithLimit(req, MAX_SMALL_JSON_BYTES);
        const body = parseJsonObjectSafely(raw, MAX_SMALL_JSON_BYTES);
        const target = (body.attestation ?? body) as HybridSignedManifest<Record<string, unknown>>;
        const keys = await deps.identityRepo.getOrCreateHybridSigningKeys();
        const result = verifyHybridAttestation(target, toPublicKeyBundle(keys));
        logSafeEvent({ event: "crypto_verify", method, route: pathname, statusCode: 200, code: result.valid ? "VALID" : "INVALID" });
        sendJson(res, 200, {
          ok: true,
          verification: result,
          manifest: result.valid ? target.manifest : undefined
        });
        return true;
      }

      // GET /api/v1/telemetry/summary (k-anonymized Vault C summary, k >= 10)
      if (method === "GET" && pathname === "/api/v1/telemetry/summary") {
        const summary = await deps.telemetryRepo.getTelemetrySummary();
        sendJson(res, 200, { ok: true, summary });
        return true;
      }

      // POST /api/v1/handoff/preflight (no DB writes)
      if (method === "POST" && pathname === "/api/v1/handoff/preflight") {
        if (!limiter.checkAndRecord(`preflight:${ipKey}`, 10, 60_000, now.getTime())) {
          logSafeEvent({ event: "rate_limited", method, route: pathname, statusCode: 429 });
          throw new DomainHttpError(429, "RATE_LIMITED", "短時間のリクエスト上限に達しました。1分後に再度お試しください。");
        }
        const raw = await readBodyWithLimit(req, MAX_PREFLIGHT_BYTES);
        const parsed = parseJsonRejectingPollution(raw);
        const validated = validateHandoffPackage(parsed, now);
        const scrubbed = scrubPayloadForBlindVault(
          validated.pkg.payload,
          validated.pkg.payload.company.dept_email,
          deps.testScrubOptions
        );

        logSafeEvent({
          event: "handoff_preflight_ok",
          method,
          route: pathname,
          statusCode: 200,
          durationMs: Date.now() - startMs
        });
        sendJson(res, 200, {
          ok: true,
          ruleDictionaryVersion: validated.ruleDictionaryVersion,
          preflight: {
            applicableCriteria: validated.applicableCount,
            clearedCriteria: validated.clearedCount,
            naCriteria: validated.naCount
          },
          companyPreview: {
            orgName: String(validated.pkg.payload.company.org_name ?? ""),
            corporateNumber: normalizeCorporateNumber(validated.pkg.payload.company.corporate_number),
            deptEmailDomain: extractEmailDomain(validated.pkg.payload.company.dept_email) ?? "",
            lastInspectionDate: String(validated.pkg.payload.company.last_inspection_date ?? "")
          },
          scrubbedPreview: {
            customAnswersCount: Object.keys(scrubbed.customAnswersScrubbed).length,
            customAnswersScrubbed: scrubbed.customAnswersScrubbed,
            scopeDiagramSvgScrubbed: scrubbed.scopeDiagramSvgScrubbed
          }
        });
        return true;
      }

      // POST /api/v1/cases/submit
      if (method === "POST" && pathname === "/api/v1/cases/submit") {
        if (!limiter.checkAndRecord(`submit:${ipKey}`, 10, 60_000, now.getTime())) {
          logSafeEvent({ event: "rate_limited", method, route: pathname, statusCode: 429 });
          throw new DomainHttpError(429, "RATE_LIMITED", "短時間のリクエスト上限に達しました。1分後に再度お試しください。");
        }

        const bearer = extractBearerToken(req);
        let authUser: VerifiedAuthIdentity;
        try {
          authUser = await deps.verifyIdToken(bearer);
        } catch {
          throw new DomainHttpError(401, "INVALID_AUTH_TOKEN", "認証トークンの検証に失敗しました。サインインし直してください。");
        }
        if (!authUser || !authUser.uid || !authUser.email || authUser.emailVerified !== true) {
          throw new DomainHttpError(401, "EMAIL_NOT_VERIFIED", "確認済みのメールアドレスでサインインしてください。");
        }

        const authEmail = authUser.email.trim().toLowerCase();
        const authDomain = extractEmailDomain(authEmail);
        if (!authDomain) {
          throw new DomainHttpError(400, "INVALID_AUTH_EMAIL", "メールアドレスの形式が不正です。");
        }
        if (isBlockedEmailDomain(authDomain)) {
          throw new DomainHttpError(
            400,
            "FREE_EMAIL_NOT_ALLOWED",
            "フリーメール・使い捨てメールは使用できません。法人独自ドメインのGoogleアカウントでサインインしてください。"
          );
        }
        const hasMx = await verifyDomainHasMx(authDomain, deps.mxResolver);
        if (!hasMx) {
          throw new DomainHttpError(400, "EMAIL_MX_NOT_FOUND", "指定されたドメインのメール受信設定（MXレコード）が確認できませんでした。");
        }

        const rawBody = await readBodyWithLimit(req, MAX_SUBMIT_BYTES);
        const body = parseJsonObjectSafely(rawBody, MAX_SUBMIT_BYTES);

        const ts = await resolveTurnstileRuntime();
        await verifyAndConsumeTurnstile(body.turnstileToken, "submit_case", undefined, {
          secretKey: ts.secretKey,
          isTestKey: ts.isTestKey,
          store: deps.turnstileStore,
          fetcher: deps.turnstileFetcher
        });

        // 4 mandatory consents including k-anonymized statistical telemetry agreement
        const consents = body.consents as Record<string, unknown> | undefined;
        if (
          !consents ||
          consents.truthfulness !== true ||
          consents.nonWarranty !== true ||
          consents.asyncFreeTerms !== true ||
          consents.statisticalTelemetry !== true
        ) {
          throw new DomainHttpError(400, "CONSENT_REQUIRED", "提出前の確認事項（全4項目・匿名統計利用同意を含む）への同意が必要です。");
        }

        const validated = validateHandoffPackage(body.handoff, now);
        const company = validated.pkg.payload.company;
        const corpDomain = extractEmailDomain(company.dept_email);
        if (!corpDomain || corpDomain !== authDomain) {
          throw new DomainHttpError(
            400,
            "EMAIL_DOMAIN_MISMATCH",
            "サインイン中のメールアドレスのドメインが、引き継ぎファイル内の担当者ドメインと一致しません。"
          );
        }

        if (!isValidBlindCaseId(body.blindCaseId)) {
          throw new DomainHttpError(400, "INVALID_BLIND_CASE_ID", "案件識別子の形式が不正です。");
        }
        const blindCaseId = body.blindCaseId;
        const wrappedIdentity = validateWrappedEnvelope(body.clientWrappedIdentity, blindCaseId);

        if (!Array.isArray(body.evidences) || body.evidences.length < 3 || body.evidences.length > 4) {
          throw new DomainHttpError(400, "INVALID_EVIDENCE_COUNT", "必須証跡画像3枚（＋任意1枚）を添付してください。");
        }
        const seenSlots = new Set<EvidenceSlotId>();
        const evidenceDocs: BlindEvidenceDoc[] = [];
        const evidenceMetas: BlindEvidenceMeta[] = [];
        const evidenceAudits: EvidenceAuditSummary[] = [];
        const expiresAt = new Date(now.getTime() + 14 * 24 * 60 * 60 * 1000).toISOString();

        for (const item of body.evidences) {
          if (!item || typeof item !== "object") {
            throw new DomainHttpError(400, "INVALID_IMAGE", "証跡画像データ形式が不正です。");
          }
          const rec = item as Record<string, unknown>;
          const slotId = String(rec.slot_id ?? "") as EvidenceSlotId;
          if (!ALLOWED_SLOTS.has(slotId) || seenSlots.has(slotId)) {
            throw new DomainHttpError(400, "INVALID_EVIDENCE_SLOT", "証跡スロット指定が不正または重複しています。");
          }
          seenSlots.add(slotId);

          const redactionCount = Number(rec.redaction_count ?? 0);
          const userConfirmedNoPii = rec.user_confirmed_no_pii === true;
          if ((!Number.isFinite(redactionCount) || redactionCount < 1) && !userConfirmedNoPii) {
            throw new DomainHttpError(
              400,
              "REDACTION_REQUIRED",
              "各証跡画像に黒塗り処理（1箇所以上）を行うか、個人情報なし確認にチェックしてください。"
            );
          }

          if (typeof rec.jpeg_b64 !== "string" || rec.jpeg_b64.length === 0) {
            throw new DomainHttpError(400, "INVALID_IMAGE", "画像バイナリが空です。");
          }
          const rawImgBuf = Buffer.from(rec.jpeg_b64, "base64");
          const sanitized = sanitizeJpegBuffer(rawImgBuf);
          const evidenceId = `${blindCaseId}_${slotId}`;

          evidenceDocs.push({
            evidence_id: evidenceId,
            blind_case_id: blindCaseId,
            slot_id: slotId,
            jpeg_b64: sanitized.base64,
            sha256: sanitized.sha256,
            expires_at: expiresAt
          });
          evidenceMetas.push({
            evidence_id: evidenceId,
            slot_id: slotId,
            redaction_count: Math.max(0, Math.trunc(redactionCount)),
            user_confirmed_no_pii: userConfirmedNoPii,
            byte_length: sanitized.byteLength,
            width: sanitized.width,
            height: sanitized.height,
            sha256: sanitized.sha256
          });
          evidenceAudits.push({
            slot_id: slotId,
            byte_length: sanitized.byteLength,
            width: sanitized.width,
            height: sanitized.height,
            redaction_count: Math.max(0, Math.trunc(redactionCount)),
            user_confirmed_no_pii: userConfirmedNoPii,
            stripped_segments: sanitized.strippedSegments,
            sha256: sanitized.sha256
          });
        }

        for (const reqSlot of REQUIRED_SLOTS) {
          if (!seenSlots.has(reqSlot)) {
            throw new DomainHttpError(400, "MISSING_REQUIRED_EVIDENCE", "必須証跡3点（MFA・バックアップ・端末保護）をすべて添付してください。");
          }
        }

        // 6-pass PII/org scrubber + Pass 6 residual assertion BEFORE touching DBs
        const scrubbedPayload = scrubPayloadForBlindVault(validated.pkg.payload, authEmail, deps.testScrubOptions);

        // Stage 1 deep linter (+ optional Stage 2 ZDR AI under monthly circuit breaker)
        const auditReport = await preScorer.score(scrubbedPayload, evidenceAudits, {
          applicableCount: validated.applicableCount,
          clearedCount: validated.clearedCount,
          naCount: validated.naCount,
          monthBucket: now.toISOString().slice(0, 7)
        });

        // If Stage 1 rejects (duplicate image hash / tiny image / boilerplate), reject cleanly
        // without locking Vault A or wasting Vault B storage, and record anonymous Vault C telemetry.
        if (auditReport.status === "AUTO_REJECTED") {
          await deps.telemetryRepo
            .recordTelemetry(
              buildAnonymousTelemetryEvent({
                now,
                coarseProfile: scrubbedPayload.coarseProfile,
                env: scrubbedPayload.env,
                applicableCount: validated.applicableCount,
                naCriteriaIds: validated.naCriteriaIds,
                stage1Flags: auditReport.flags,
                outcome: "AUTO_REJECTED"
              })
            )
            .catch(() => undefined);
          logSafeEvent({
            event: "stage1_auto_rejected",
            method,
            route: pathname,
            statusCode: 422,
            code: auditReport.flags[0] ?? "STAGE1_REJECTED"
          });
          sendJson(res, 422, {
            ok: false,
            code: "STAGE1_LINTER_REJECTED",
            message: "自動事前チェックで不備が見つかりました。内容を修正のうえ再提出してください。",
            deterministicAudit: auditReport
          });
          return true;
        }

        const pepper = await deps.identityRepo.getOrCreateCorpPepper();
        const corpDigits = normalizeCorporateNumber(company.corporate_number);
        const orgHash = crypto.createHmac("sha256", pepper).update(corpDigits, "utf8").digest("hex");

        const rollback = await deps.identityRepo.checkAndAcquireOrgLock({
          org_hash: orgHash,
          corporate_number: corpDigits,
          org_name: String(company.org_name ?? "").trim(),
          hq_location: String(company.hq_location ?? "").trim().slice(0, 300),
          representative_title: String(company.representative_title ?? "").trim().slice(0, 100),
          representative_name: String(company.representative_name ?? "").trim().slice(0, 100),
          verified_email: authEmail,
          submitter_uid: authUser.uid,
          now
        });

        const createdDateBucket = now.toISOString().slice(0, 10);
        try {
          await deps.blindRepo.saveBlindCase(
            {
              blind_case_id: blindCaseId,
              created_date_bucket: createdDateBucket,
              expires_at: expiresAt,
              status: auditReport.status,
              rule_dictionary_version: validated.ruleDictionaryVersion,
              applicable_count: validated.applicableCount,
              na_criteria_ids: validated.naCriteriaIds,
              scrubbed_payload: scrubbedPayload,
              redacted_images: evidenceMetas,
              client_wrapped_identity: wrappedIdentity,
              deterministic_audit: auditReport
            },
            evidenceDocs
          );
        } catch (err) {
          await deps.identityRepo.rollbackOrgLock(orgHash, rollback);
          throw err;
        }

        logSafeEvent({
          event: "case_submitted",
          method,
          route: pathname,
          statusCode: 201,
          durationMs: Date.now() - startMs,
          mode: auditReport.mode
        });

        sendJson(res, 201, {
          ok: true,
          blindCaseId,
          status: auditReport.status,
          lane: auditReport.lane,
          createdDateBucket,
          expiresAt,
          deterministicAudit: {
            mode: auditReport.mode,
            score: auditReport.score,
            lane: auditReport.lane,
            checks: auditReport.checks,
            flags: auditReport.flags
          }
        });
        return true;
      }

      // ===== Reviewer 30-Second Blind Cockpit API (Vault A corporate identities NEVER accessed) =====
      if (method === "GET" && pathname === "/api/v1/reviewer/me") {
        const reviewer = await authenticateReviewer(req);
        sendJson(res, 200, { ok: true, reviewer });
        return true;
      }

      if (method === "GET" && pathname === "/api/v1/reviewer/cases") {
        await authenticateReviewer(req);
        const queue = await deps.blindRepo.listReviewerQueue();
        sendJson(res, 200, { ok: true, queue });
        return true;
      }

      const revCaseMatch = pathname.match(/^\/api\/v1\/reviewer\/cases\/([^/]+)$/);
      if (method === "GET" && revCaseMatch) {
        await authenticateReviewer(req);
        const blindCaseId = revCaseMatch[1];
        if (!isValidBlindCaseId(blindCaseId)) {
          throw new DomainHttpError(400, "INVALID_BLIND_CASE_ID", "案件番号の形式が不正です。");
        }
        const detail = await deps.blindRepo.getBlindCaseForReviewer(blindCaseId);
        if (!detail) {
          throw new DomainHttpError(404, "CASE_NOT_FOUND", "案件が見つかりません。");
        }
        sendJson(res, 200, { ok: true, detail });
        return true;
      }

      const revDecideMatch = pathname.match(/^\/api\/v1\/reviewer\/cases\/([^/]+)\/decide$/);
      if (method === "POST" && revDecideMatch) {
        const reviewer = await authenticateReviewer(req);
        const blindCaseId = revDecideMatch[1];
        if (!isValidBlindCaseId(blindCaseId)) {
          throw new DomainHttpError(400, "INVALID_BLIND_CASE_ID", "案件番号の形式が不正です。");
        }
        const rec = await deps.blindRepo.getBlindCaseRecord(blindCaseId);
        if (!rec) {
          throw new DomainHttpError(404, "CASE_NOT_FOUND", "案件が見つかりません。");
        }
        if (rec.status !== "QUEUED_HUMAN") {
          throw new DomainHttpError(409, "INVALID_CASE_STATE", "この案件はすでに判定済みです。");
        }

        const raw = await readBodyWithLimit(req, MAX_SMALL_JSON_BYTES);
        const body = parseJsonObjectSafely(raw, MAX_SMALL_JSON_BYTES);
        const decision = String(body.decision ?? "").toUpperCase();

        if (decision === "APPROVE") {
          const keys = await deps.identityRepo.getOrCreateHybridSigningKeys();
          const scrubbedSha = crypto
            .createHash("sha256")
            .update(JSON.stringify(rec.scrubbed_payload), "utf8")
            .digest("hex");
          const confirmedDate = now.toISOString().slice(0, 10);
          const approvalManifest: ReviewerApprovalManifest = {
            blindCaseId,
            decision: "APPROVE",
            confirmedDate,
            reviewerName: reviewer.name,
            reviewerExpertId: reviewer.expertId,
            ruleDictionaryVersion: rec.rule_dictionary_version,
            scrubbedPayloadSha256: scrubbedSha
          };
          const signedApproval = signCanonicalManifest(approvalManifest, keys);
          await deps.blindRepo.saveReviewerDecision(blindCaseId, {
            status: "APPROVED_READY",
            reviewer_approval: signedApproval
          });
          logSafeEvent({ event: "reviewer_decision", method, route: "/api/v1/reviewer/cases/:id/decide", statusCode: 200, code: "APPROVE" });
          sendJson(res, 200, { ok: true, status: "APPROVED_READY", confirmedDate });
          return true;
        }

        if (decision === "REJECT") {
          const rawCodes = Array.isArray(body.rejectionCodes) ? body.rejectionCodes.map((x) => String(x)) : [];
          const presetMap = new Map(REJECTION_REASON_PRESETS.map((p) => [p.code, p.label]));
          const validCodes = rawCodes.filter((c) => presetMap.has(c));
          const reasons = validCodes.map((c) => presetMap.get(c)!);
          if (reasons.length === 0) {
            reasons.push("提出された証跡画像または記述内容の適合性を確認できませんでした。");
            validCodes.push("REJECT_GENERAL");
          }
          await deps.blindRepo.saveReviewerDecision(blindCaseId, {
            status: "REJECTED",
            rejection_codes: validCodes,
            rejection_reasons: reasons
          });
          logSafeEvent({ event: "reviewer_decision", method, route: "/api/v1/reviewer/cases/:id/decide", statusCode: 200, code: "REJECT" });
          sendJson(res, 200, { ok: true, status: "REJECTED", rejectionReasons: reasons });
          return true;
        }

        throw new DomainHttpError(400, "INVALID_DECISION", "decision は APPROVE または REJECT を指定してください。");
      }

      // ===== Pickup Status, RAM Signed XLSX Redeem & Immediate Vault B Purge =====
      const statusMatch = pathname.match(/^\/api\/v1\/pickup\/([^/]+)\/status$/);
      if (method === "GET" && statusMatch) {
        if (!limiter.checkAndRecord(`pickup:${ipKey}`, 15, 60_000, now.getTime())) {
          logSafeEvent({ event: "rate_limited", method, route: "/api/v1/pickup/:id/status", statusCode: 429 });
          throw new DomainHttpError(429, "RATE_LIMITED", "照会回数の上限に達しました。1分後に再度お試しください。");
        }
        const blindCaseId = statusMatch[1];
        if (!isValidBlindCaseId(blindCaseId)) {
          throw new DomainHttpError(400, "INVALID_BLIND_CASE_ID", "案件番号の形式が不正です。");
        }
        const info = await deps.blindRepo.getBlindCaseStatus(blindCaseId);
        if (!info) {
          throw new DomainHttpError(404, "CASE_NOT_FOUND", "指定された案件番号は見つかりません（または受取済・期限切れ削除済みです）。");
        }
        logSafeEvent({ event: "pickup_status_ok", method, route: "/api/v1/pickup/:id/status", statusCode: 200 });
        sendJson(res, 200, { ok: true, caseInfo: info });
        return true;
      }

      const redeemMatch = pathname.match(/^\/api\/v1\/pickup\/([^/]+)\/redeem$/);
      if (method === "POST" && redeemMatch) {
        const blindCaseId = redeemMatch[1];
        if (!isValidBlindCaseId(blindCaseId)) {
          throw new DomainHttpError(400, "INVALID_BLIND_CASE_ID", "案件番号の形式が不正です。");
        }
        const raw = await readBodyWithLimit(req, MAX_SMALL_JSON_BYTES);
        const body = parseJsonObjectSafely(raw, MAX_SMALL_JSON_BYTES);

        const ts = await resolveTurnstileRuntime();
        await verifyAndConsumeTurnstile(body.turnstileToken, "pickup_redeem", undefined, {
          secretKey: ts.secretKey,
          isTestKey: ts.isTestKey,
          store: deps.turnstileStore,
          fetcher: deps.turnstileFetcher
        });

        const rec = await deps.blindRepo.getBlindCaseRecord(blindCaseId);
        if (!rec) {
          throw new DomainHttpError(404, "CASE_NOT_FOUND", "案件が見つかりません（すでに受取完了・削除済みの可能性があります）。");
        }
        if (rec.status !== "APPROVED_READY" || !rec.reviewer_approval) {
          throw new DomainHttpError(409, "NOT_READY_FOR_PICKUP", "この案件はまだ確認完了していません。");
        }

        const keys = await deps.identityRepo.getOrCreateHybridSigningKeys();
        const approvalCheck = verifyHybridAttestation(rec.reviewer_approval, toPublicKeyBundle(keys));
        if (!approvalCheck.valid) {
          throw new DomainHttpError(500, "APPROVAL_SIG_INVALID", "確認署名の整合性検証に失敗しました。");
        }

        const kPickup = decodePickupKey(body.kPickupB64Url);
        try {
          let decrypted: Record<string, unknown>;
          try {
            decrypted = decryptIdentityWithPickupKey(rec.client_wrapped_identity, kPickup, blindCaseId);
          } catch {
            throw new DomainHttpError(403, "PICKUP_KEY_INVALID", "受取鍵（K_pickup）が一致しないため復号できませんでした。");
          }

          const decryptedIdentity: Record<string, string> = {};
          for (const f of ["org_name", "corporate_number", "hq_location", "representative_title", "representative_name", "scope_unit_label"]) {
            if (decrypted[f] !== undefined) decryptedIdentity[f] = String(decrypted[f]);
          }
          const decryptedCustom =
            decrypted.customAnswers && typeof decrypted.customAnswers === "object"
              ? (decrypted.customAnswers as Record<string, string>)
              : undefined;

          const approvalManifest = rec.reviewer_approval.manifest;
          const signedXlsx = buildSignedOfficialXlsxInRam({
            blindCaseId,
            ruleDictionaryVersion: rec.rule_dictionary_version,
            env: rec.scrubbed_payload.env,
            criterionDone: rec.scrubbed_payload.criterionDone,
            decryptedIdentity,
            decryptedCustomAnswers: decryptedCustom,
            reviewerName: approvalManifest.reviewerName,
            reviewerExpertId: approvalManifest.reviewerExpertId,
            confirmedDate: approvalManifest.confirmedDate,
            reviewerApprovalSha256: rec.reviewer_approval.signature.manifestSha256,
            signingKeys: keys
          });

          // Extract k-anonymized statistical telemetry to Vault C (ZERO PII, ZERO join keys)
          await deps.telemetryRepo
            .recordTelemetry(
              buildAnonymousTelemetryEvent({
                now,
                coarseProfile: rec.scrubbed_payload.coarseProfile,
                env: rec.scrubbed_payload.env,
                applicableCount: rec.applicable_count ?? 76,
                naCriteriaIds: rec.na_criteria_ids ?? [],
                stage1Flags: rec.deterministic_audit?.flags ?? [],
                outcome: "APPROVED"
              })
            )
            .catch(() => undefined);

          // Immediately purge Vault B case + redacted evidence JPEGs
          await deps.blindRepo.purgeBlindCaseCompletely(blindCaseId);

          // Release Vault A corporate simultaneous-case lock using decrypted corp number in RAM
          const corpDigits = normalizeCorporateNumber(decryptedIdentity.corporate_number);
          if (corpDigits) {
            const pepper = await deps.identityRepo.getOrCreateCorpPepper();
            const orgHash = crypto.createHmac("sha256", pepper).update(corpDigits, "utf8").digest("hex");
            await deps.identityRepo.releaseOrgLock(orgHash);
          }

          logSafeEvent({ event: "pickup_redeemed_and_purged", method, route: "/api/v1/pickup/:id/redeem", statusCode: 200 });
          sendJson(res, 200, {
            ok: true,
            purged: true,
            filename: signedXlsx.filename,
            xlsxBase64: signedXlsx.xlsxBuffer.toString("base64"),
            attestation: signedXlsx.attestation
          });
          return true;
        } finally {
          kPickup.fill(0);
        }
      }

      const ackRejectMatch = pathname.match(/^\/api\/v1\/pickup\/([^/]+)\/ack-reject$/);
      if (method === "POST" && ackRejectMatch) {
        const blindCaseId = ackRejectMatch[1];
        if (!isValidBlindCaseId(blindCaseId)) {
          throw new DomainHttpError(400, "INVALID_BLIND_CASE_ID", "案件番号の形式が不正です。");
        }
        const raw = await readBodyWithLimit(req, MAX_SMALL_JSON_BYTES);
        const body = parseJsonObjectSafely(raw, MAX_SMALL_JSON_BYTES);

        const ts = await resolveTurnstileRuntime();
        await verifyAndConsumeTurnstile(body.turnstileToken, "pickup_redeem", undefined, {
          secretKey: ts.secretKey,
          isTestKey: ts.isTestKey,
          store: deps.turnstileStore,
          fetcher: deps.turnstileFetcher
        });

        const rec = await deps.blindRepo.getBlindCaseRecord(blindCaseId);
        if (!rec) {
          throw new DomainHttpError(404, "CASE_NOT_FOUND", "案件が見つかりません。");
        }
        if (rec.status !== "REJECTED" && rec.status !== "AUTO_REJECTED") {
          throw new DomainHttpError(409, "INVALID_CASE_STATE", "差戻し状態の案件のみロック解除できます。");
        }

        const kPickup = decodePickupKey(body.kPickupB64Url);
        try {
          let decrypted: Record<string, unknown>;
          try {
            decrypted = decryptIdentityWithPickupKey(rec.client_wrapped_identity, kPickup, blindCaseId);
          } catch {
            throw new DomainHttpError(403, "PICKUP_KEY_INVALID", "受取鍵（K_pickup）が一致しないため復号できませんでした。");
          }

          await deps.telemetryRepo
            .recordTelemetry(
              buildAnonymousTelemetryEvent({
                now,
                coarseProfile: rec.scrubbed_payload.coarseProfile,
                env: rec.scrubbed_payload.env,
                applicableCount: rec.applicable_count ?? 76,
                naCriteriaIds: rec.na_criteria_ids ?? [],
                stage1Flags: rec.deterministic_audit?.flags ?? [],
                rejectionTags: rec.rejection_codes ?? [],
                outcome: "REJECTED"
              })
            )
            .catch(() => undefined);

          await deps.blindRepo.purgeBlindCaseCompletely(blindCaseId);

          const corpDigits = normalizeCorporateNumber(decrypted.corporate_number);
          if (corpDigits) {
            const pepper = await deps.identityRepo.getOrCreateCorpPepper();
            const orgHash = crypto.createHmac("sha256", pepper).update(corpDigits, "utf8").digest("hex");
            await deps.identityRepo.releaseOrgLock(orgHash);
          }

          logSafeEvent({ event: "pickup_reject_acked_and_purged", method, route: "/api/v1/pickup/:id/ack-reject", statusCode: 200 });
          sendJson(res, 200, { ok: true, purged: true, unlocked: true });
          return true;
        } finally {
          kPickup.fill(0);
        }
      }

      sendJson(res, 404, { ok: false, code: "NOT_FOUND", message: "APIエンドポイントが見つかりません。" });
      return true;
    } catch (err) {
      if (err instanceof DomainHttpError) {
        logSafeEvent({
          event: pathname.includes("preflight") ? "handoff_preflight_rejected" : "case_submit_rejected",
          method,
          route: pathname.startsWith("/api/v1/pickup/")
            ? "/api/v1/pickup/:id/*"
            : pathname.startsWith("/api/v1/reviewer/cases/")
            ? "/api/v1/reviewer/cases/:id/*"
            : pathname,
          statusCode: err.statusCode,
          code: err.code
        });
        sendJson(res, err.statusCode, { ok: false, code: err.code, message: err.message });
        return true;
      }
      logSafeEvent({
        event: "internal_error",
        method,
        route: pathname.startsWith("/api/v1/pickup/") ? "/api/v1/pickup/:id/*" : pathname,
        statusCode: 500
      });
      sendJson(res, 500, { ok: false, code: "INTERNAL_ERROR", message: "サーバー内部エラーが発生しました。" });
      return true;
    }
  };
}

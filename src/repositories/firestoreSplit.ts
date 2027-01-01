import crypto from "node:crypto";
import { App } from "firebase-admin/app";
import { FieldValue, Firestore, getFirestore } from "firebase-admin/firestore";
import { DomainHttpError } from "../domain/handoffValidator";
import { generateHybridSigningKeyPair, HybridSignedManifest, HybridSigningKeyPair } from "../domain/hybridPqcSigner";
import { AnonymousTelemetryEvent, assertTelemetryEventIsNonIdentifying } from "../domain/telemetryExtractor";
import { TurnstileStore } from "../domain/turnstile";
import {
  BlindCasePublicStatus,
  BlindEvidenceDoc,
  BlindVaultRecord,
  BlindVaultRepository,
  IdentityVaultRecord,
  IdentityVaultRepository,
  LockRollbackSnapshot,
  ReviewerApprovalManifest,
  ReviewerCaseDetail,
  ReviewerProfile,
  ReviewerQueueItem,
  TelemetrySummary,
  TelemetryVaultRepository,
  TurnstileRuntimeConfig
} from "./types";

export const VAULT_A_DB_ID = "scs-vault-a-identity";
export const VAULT_B_DB_ID = "scs-vault-b-blind";
export const VAULT_C_DB_ID = "scs-vault-c-telemetry";

const DAY_MS = 24 * 60 * 60 * 1000;
const LOCK_DURATION_MS = 14 * DAY_MS;

function isAlreadyExistsError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const e = err as { code?: number | string; message?: string };
  return e.code === 6 || e.code === "already-exists" || /ALREADY_EXISTS|already exists/i.test(String(e.message ?? ""));
}

/**
 * Physically separated Vault A adapter (scs-vault-a-identity).
 * Stores corporate locks, CSPRNG pepper, Hybrid PQC signing keys, reviewer allowlist,
 * Turnstile runtime secrets, and monthly AI quota counters.
 * NEVER stores blind_case_id or security assessment answers.
 */
export class FirestoreVaultARepo implements IdentityVaultRepository {
  private readonly db: Firestore;
  private cachedPepper: Buffer | null = null;
  private cachedHybridKeys: HybridSigningKeyPair | null = null;

  constructor(adminApp: App, databaseId: string = VAULT_A_DB_ID) {
    this.db = getFirestore(adminApp, databaseId);
  }

  async getOrCreateCorpPepper(): Promise<Buffer> {
    if (this.cachedPepper) return this.cachedPepper;
    const ref = this.db.collection("system_secrets").doc("corp_hmac_pepper");
    const snap = await ref.get();
    if (snap.exists) {
      const val = snap.data()?.value_b64;
      if (typeof val === "string" && val.length >= 32) {
        this.cachedPepper = Buffer.from(val, "base64");
        return this.cachedPepper;
      }
    }
    const generated = crypto.randomBytes(32);
    try {
      await ref.create({
        value_b64: generated.toString("base64"),
        created_at: new Date().toISOString()
      });
      this.cachedPepper = generated;
      return generated;
    } catch (err) {
      if (isAlreadyExistsError(err)) {
        const retry = await ref.get();
        const val = retry.data()?.value_b64;
        if (typeof val === "string" && val.length >= 32) {
          this.cachedPepper = Buffer.from(val, "base64");
          return this.cachedPepper;
        }
      }
      throw err;
    }
  }

  async getOrCreateHybridSigningKeys(): Promise<HybridSigningKeyPair> {
    if (this.cachedHybridKeys) return this.cachedHybridKeys;
    const ref = this.db.collection("system_secrets").doc("hybrid_pqc_signing_key_v1");
    const snap = await ref.get();
    if (snap.exists) {
      const d = snap.data() as HybridSigningKeyPair | undefined;
      if (d?.keyId && d?.ed25519PrivatePem && d?.mlDsa65SecretKeyB64) {
        this.cachedHybridKeys = d;
        return d;
      }
    }
    const generated = generateHybridSigningKeyPair();
    try {
      await ref.create({ ...generated });
      this.cachedHybridKeys = generated;
      return generated;
    } catch (err) {
      if (isAlreadyExistsError(err)) {
        const retry = await ref.get();
        const d = retry.data() as HybridSigningKeyPair | undefined;
        if (d?.keyId && d?.ed25519PrivatePem && d?.mlDsa65SecretKeyB64) {
          this.cachedHybridKeys = d;
          return d;
        }
      }
      throw err;
    }
  }

  async getReviewerProfileIfAllowed(email: string): Promise<ReviewerProfile | null> {
    const target = email.trim().toLowerCase();
    const snap = await this.db.collection("system_secrets").doc("reviewer_allowlist").get();
    if (!snap.exists) return null;
    const entries = snap.data()?.reviewers;
    if (!Array.isArray(entries)) return null;
    for (const item of entries) {
      if (item && typeof item === "object") {
        const rec = item as Record<string, unknown>;
        if (String(rec.email ?? "").trim().toLowerCase() === target) {
          return {
            email: target,
            name: String(rec.name ?? ""),
            expertId: String(rec.expertId ?? rec.expert_id ?? "")
          };
        }
      }
    }
    return null;
  }

  async getTurnstileRuntimeConfig(): Promise<TurnstileRuntimeConfig | null> {
    const snap = await this.db.collection("system_secrets").doc("turnstile_config").get();
    if (!snap.exists) return null;
    const d = snap.data();
    const siteKey = String(d?.site_key ?? "").trim();
    const secretKey = String(d?.secret_key ?? "").trim();
    if (!siteKey || !secretKey) return null;
    return { siteKey, secretKey, isTestKey: Boolean(d?.is_test_key === true) };
  }

  async tryConsumeMonthlyAiQuota(monthBucket: string, maxCalls: number): Promise<boolean> {
    const ref = this.db.collection("system_quotas").doc(`ai_${monthBucket}`);
    return this.db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      const count = snap.exists ? Number(snap.data()?.count ?? 0) : 0;
      if (count >= maxCalls) return false;
      if (!snap.exists) {
        tx.create(ref, { month_bucket: monthBucket, count: 1, updated_at: new Date().toISOString() });
      } else {
        tx.update(ref, { count: FieldValue.increment(1), updated_at: new Date().toISOString() });
      }
      return true;
    });
  }

  async checkAndAcquireOrgLock(input: {
    org_hash: string;
    corporate_number: string;
    org_name: string;
    hq_location: string;
    representative_title: string;
    representative_name: string;
    verified_email: string;
    submitter_uid: string;
    now: Date;
  }): Promise<LockRollbackSnapshot> {
    const ref = this.db.collection("identities").doc(input.org_hash);
    const nowIso = input.now.toISOString();
    const lockUntilIso = new Date(input.now.getTime() + LOCK_DURATION_MS).toISOString();

    return this.db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (snap.exists) {
        const existing = snap.data() as IdentityVaultRecord;
        const snapshot: LockRollbackSnapshot = { existed: true, previous: { ...existing } };

        if (existing.active_case_lock_until && Date.parse(existing.active_case_lock_until) > input.now.getTime()) {
          throw new DomainHttpError(
            429,
            "ACTIVE_CASE_LOCKED",
            "同一法人番号で確認進行中の案件があります（1法人につき同時1件まで）。完了または差戻し後に再提出できます。"
          );
        }
        const elapsed = input.now.getTime() - Date.parse(existing.window_start_at);
        const resetWindow = !Number.isFinite(elapsed) || elapsed >= DAY_MS;
        const currentCount = resetWindow ? 0 : existing.submit_count_24h;
        const windowStart = resetWindow ? nowIso : existing.window_start_at;

        if (currentCount >= 2) {
          throw new DomainHttpError(
            429,
            "DAILY_LIMIT_EXCEEDED",
            "同一法人からの提出上限（24時間あたり2回）に達しました。しばらく経ってから再度お試しください。"
          );
        }

        const nextRecord: IdentityVaultRecord = {
          ...existing,
          org_name: input.org_name,
          hq_location: input.hq_location,
          representative_title: input.representative_title,
          representative_name: input.representative_name,
          verified_email: input.verified_email,
          submitter_uid: input.submitter_uid,
          active_case_lock_until: lockUntilIso,
          submit_count_24h: currentCount + 1,
          window_start_at: windowStart,
          updated_at: nowIso
        };
        tx.set(ref, nextRecord);
        return snapshot;
      }

      const freshRecord: IdentityVaultRecord = {
        org_hash: input.org_hash,
        corporate_number: input.corporate_number,
        org_name: input.org_name,
        hq_location: input.hq_location,
        representative_title: input.representative_title,
        representative_name: input.representative_name,
        verified_email: input.verified_email,
        submitter_uid: input.submitter_uid,
        active_case_lock_until: lockUntilIso,
        submit_count_24h: 1,
        window_start_at: nowIso,
        created_at: nowIso,
        updated_at: nowIso
      };
      tx.create(ref, freshRecord);
      return { existed: false };
    });
  }

  async rollbackOrgLock(orgHash: string, snapshot: LockRollbackSnapshot): Promise<void> {
    const ref = this.db.collection("identities").doc(orgHash);
    if (!snapshot.existed) {
      await ref.delete();
    } else if (snapshot.previous) {
      await ref.set(snapshot.previous);
    }
  }

  async releaseOrgLock(orgHash: string): Promise<void> {
    const ref = this.db.collection("identities").doc(orgHash);
    const snap = await ref.get();
    if (!snap.exists) return;
    await ref.update({
      active_case_lock_until: null,
      updated_at: new Date().toISOString()
    });
  }
}

/**
 * Physically separated Vault B adapter (scs-vault-b-blind).
 * Stores ONLY anonymous scrubbed cases, separate JPEG evidence docs (<=180KB),
 * and single-use Turnstile consumption hashes. Purged immediately upon pickup.
 */
export class FirestoreVaultBRepo implements BlindVaultRepository, TurnstileStore {
  private readonly db: Firestore;

  constructor(adminApp: App, databaseId: string = VAULT_B_DB_ID) {
    this.db = getFirestore(adminApp, databaseId);
  }

  async saveBlindCase(record: BlindVaultRecord, evidences: BlindEvidenceDoc[]): Promise<void> {
    const caseRef = this.db.collection("blind_cases").doc(record.blind_case_id);
    try {
      await caseRef.create(record);
    } catch (err) {
      if (isAlreadyExistsError(err)) {
        throw new DomainHttpError(409, "CASE_ID_EXISTS", "案件IDが重複しました。もう一度お試しください。");
      }
      throw err;
    }

    try {
      for (const ev of evidences) {
        await this.db.collection("blind_evidences").doc(ev.evidence_id).create(ev);
      }
    } catch (err) {
      await caseRef.delete().catch(() => undefined);
      throw err;
    }
  }

  async getBlindCaseStatus(blindCaseId: string): Promise<BlindCasePublicStatus | null> {
    const snap = await this.db.collection("blind_cases").doc(blindCaseId).get();
    if (!snap.exists) return null;
    const rec = snap.data() as BlindVaultRecord;
    return {
      blind_case_id: rec.blind_case_id,
      status: rec.status,
      created_date_bucket: rec.created_date_bucket,
      expires_at: rec.expires_at,
      evidence_count: Array.isArray(rec.redacted_images) ? rec.redacted_images.length : 0,
      deterministic_score: rec.deterministic_audit?.score ?? 0,
      deterministic_mode: rec.deterministic_audit?.mode ?? "MODE_0_DETERMINISTIC_ZERO_COST",
      lane: rec.deterministic_audit?.lane ?? "FOCUSED_REVIEW",
      checks: Array.isArray(rec.deterministic_audit?.checks) ? rec.deterministic_audit.checks : [],
      flags: Array.isArray(rec.deterministic_audit?.flags) ? rec.deterministic_audit.flags : [],
      rejection_reasons: rec.rejection_reasons,
      rejection_codes: rec.rejection_codes
    };
  }

  async getBlindCaseRecord(blindCaseId: string): Promise<BlindVaultRecord | null> {
    const snap = await this.db.collection("blind_cases").doc(blindCaseId).get();
    if (!snap.exists) return null;
    return snap.data() as BlindVaultRecord;
  }

  async listReviewerQueue(): Promise<ReviewerQueueItem[]> {
    const snap = await this.db.collection("blind_cases").where("status", "==", "QUEUED_HUMAN").limit(50).get();
    const items: ReviewerQueueItem[] = [];
    for (const doc of snap.docs) {
      const rec = doc.data() as BlindVaultRecord;
      items.push({
        blind_case_id: rec.blind_case_id,
        status: rec.status,
        lane: rec.deterministic_audit?.lane ?? "FOCUSED_REVIEW",
        created_date_bucket: rec.created_date_bucket,
        expires_at: rec.expires_at,
        evidence_count: Array.isArray(rec.redacted_images) ? rec.redacted_images.length : 0,
        deterministic_score: rec.deterministic_audit?.score ?? 0,
        flags: Array.isArray(rec.deterministic_audit?.flags) ? rec.deterministic_audit.flags : [],
        summary_lines: Array.isArray(rec.deterministic_audit?.summaryLines) ? rec.deterministic_audit.summaryLines : [],
        recommended_minutes: rec.deterministic_audit?.recommendedMinutesForHuman ?? 2
      });
    }
    return items.sort((a, b) => a.created_date_bucket.localeCompare(b.created_date_bucket));
  }

  async getBlindCaseForReviewer(blindCaseId: string): Promise<ReviewerCaseDetail | null> {
    const snap = await this.db.collection("blind_cases").doc(blindCaseId).get();
    if (!snap.exists) return null;
    const raw = snap.data() as BlindVaultRecord;
    const { client_wrapped_identity: _omit, ...safeRecord } = raw;

    const evidences: ReviewerCaseDetail["evidences"] = [];
    for (const meta of raw.redacted_images ?? []) {
      const evSnap = await this.db.collection("blind_evidences").doc(meta.evidence_id).get();
      if (evSnap.exists) {
        const ev = evSnap.data() as BlindEvidenceDoc;
        evidences.push({
          slot_id: meta.slot_id,
          jpeg_b64: ev.jpeg_b64,
          byte_length: meta.byte_length,
          redaction_count: meta.redaction_count
        });
      }
    }
    return { record: safeRecord, evidences };
  }

  async saveReviewerDecision(
    blindCaseId: string,
    update: {
      status: "APPROVED_READY" | "REJECTED";
      reviewer_approval?: HybridSignedManifest<ReviewerApprovalManifest>;
      rejection_reasons?: string[];
      rejection_codes?: string[];
    }
  ): Promise<void> {
    const ref = this.db.collection("blind_cases").doc(blindCaseId);
    const snap = await ref.get();
    if (!snap.exists) throw new DomainHttpError(404, "CASE_NOT_FOUND", "案件が見つかりません。");
    const rec = snap.data() as BlindVaultRecord;

    if (update.status === "APPROVED_READY") {
      await ref.update({
        status: "APPROVED_READY",
        reviewer_approval: update.reviewer_approval ?? null
      });
    } else {
      await ref.update({
        status: "REJECTED",
        rejection_reasons: update.rejection_reasons ?? [],
        rejection_codes: update.rejection_codes ?? [],
        redacted_images: []
      });
      // Immediately delete redacted evidence JPEGs on rejection.
      for (const meta of rec.redacted_images ?? []) {
        await this.db.collection("blind_evidences").doc(meta.evidence_id).delete().catch(() => undefined);
      }
    }
  }

  async purgeBlindCaseCompletely(blindCaseId: string): Promise<void> {
    const ref = this.db.collection("blind_cases").doc(blindCaseId);
    const snap = await ref.get();
    const rec = snap.exists ? (snap.data() as BlindVaultRecord) : null;
    for (const meta of rec?.redacted_images ?? []) {
      await this.db.collection("blind_evidences").doc(meta.evidence_id).delete().catch(() => undefined);
    }
    const evSnap = await this.db.collection("blind_evidences").where("blind_case_id", "==", blindCaseId).get();
    for (const doc of evSnap.docs) {
      await doc.ref.delete().catch(() => undefined);
    }
    await ref.delete().catch(() => undefined);
  }

  async consumeTokenOnce(tokenHash: string, action: string, ttlMs: number): Promise<boolean> {
    const ref = this.db.collection("turnstile_consumptions").doc(tokenHash);
    const now = Date.now();
    try {
      await ref.create({
        token_hash: tokenHash,
        action,
        consumed_at: new Date(now).toISOString(),
        expires_at: new Date(now + ttlMs).toISOString()
      });
      return true;
    } catch (err) {
      if (isAlreadyExistsError(err)) {
        return false;
      }
      throw err;
    }
  }
}

/**
 * Physically separated Vault C adapter (scs-vault-c-telemetry).
 * Stores permanent k-anonymized ASCII-only statistical events. ZERO PII, ZERO join keys.
 */
export class FirestoreVaultCRepo implements TelemetryVaultRepository {
  private readonly db: Firestore;

  constructor(adminApp: App, databaseId: string = VAULT_C_DB_ID) {
    this.db = getFirestore(adminApp, databaseId);
  }

  async recordTelemetry(event: AnonymousTelemetryEvent): Promise<void> {
    assertTelemetryEventIsNonIdentifying(event);
    const docId = crypto.randomUUID();
    await this.db.collection("telemetry_events").doc(docId).create(event);
  }

  async getTelemetrySummary(): Promise<TelemetrySummary> {
    const snap = await this.db.collection("telemetry_events").limit(500).get();
    const byOutcome: Record<string, number> = {};
    const byIndustryRaw: Record<string, number> = {};
    for (const doc of snap.docs) {
      const ev = doc.data() as AnonymousTelemetryEvent;
      byOutcome[ev.outcome] = (byOutcome[ev.outcome] ?? 0) + 1;
      byIndustryRaw[ev.industry_coarse] = (byIndustryRaw[ev.industry_coarse] ?? 0) + 1;
    }
    const byIndustryKSafe: Record<string, number> = {};
    for (const [k, v] of Object.entries(byIndustryRaw)) {
      if (v >= 10) byIndustryKSafe[k] = v;
    }
    return {
      total_events: snap.size,
      by_outcome: byOutcome,
      by_industry_k_safe: byIndustryKSafe
    };
  }
}

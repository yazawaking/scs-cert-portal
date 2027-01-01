import crypto from "node:crypto";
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

const DAY_MS = 24 * 60 * 60 * 1000;
const LOCK_DURATION_MS = 14 * DAY_MS;

export class MemoryIdentityVaultRepo implements IdentityVaultRepository {
  public readonly identities = new Map<string, IdentityVaultRecord>();
  public readonly reviewers = new Map<string, ReviewerProfile>();
  public readonly aiQuotas = new Map<string, number>();
  private pepper: Buffer;
  private hybridKeys: HybridSigningKeyPair | null = null;
  private turnstileCfg: TurnstileRuntimeConfig | null = null;

  constructor(pepper?: Buffer) {
    this.pepper = pepper ?? crypto.randomBytes(32);
  }

  addReviewer(profile: ReviewerProfile): void {
    this.reviewers.set(profile.email.trim().toLowerCase(), profile);
  }

  setTurnstileRuntimeConfig(cfg: TurnstileRuntimeConfig | null): void {
    this.turnstileCfg = cfg;
  }

  async getOrCreateCorpPepper(): Promise<Buffer> {
    return this.pepper;
  }

  async getOrCreateHybridSigningKeys(): Promise<HybridSigningKeyPair> {
    if (!this.hybridKeys) {
      this.hybridKeys = generateHybridSigningKeyPair();
    }
    return this.hybridKeys;
  }

  async getReviewerProfileIfAllowed(email: string): Promise<ReviewerProfile | null> {
    return this.reviewers.get(email.trim().toLowerCase()) ?? null;
  }

  async getTurnstileRuntimeConfig(): Promise<TurnstileRuntimeConfig | null> {
    return this.turnstileCfg;
  }

  async tryConsumeMonthlyAiQuota(monthBucket: string, maxCalls: number): Promise<boolean> {
    const cur = this.aiQuotas.get(monthBucket) ?? 0;
    if (cur >= maxCalls) return false;
    this.aiQuotas.set(monthBucket, cur + 1);
    return true;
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
    const existing = this.identities.get(input.org_hash);
    const snapshot: LockRollbackSnapshot = {
      existed: Boolean(existing),
      previous: existing ? { ...existing } : undefined
    };

    const nowIso = input.now.toISOString();
    const lockUntilIso = new Date(input.now.getTime() + LOCK_DURATION_MS).toISOString();

    if (existing) {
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

      this.identities.set(input.org_hash, {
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
      });
      return snapshot;
    }

    this.identities.set(input.org_hash, {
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
    });
    return snapshot;
  }

  async rollbackOrgLock(orgHash: string, snapshot: LockRollbackSnapshot): Promise<void> {
    if (!snapshot.existed) {
      this.identities.delete(orgHash);
    } else if (snapshot.previous) {
      this.identities.set(orgHash, { ...snapshot.previous });
    }
  }

  async releaseOrgLock(orgHash: string): Promise<void> {
    const existing = this.identities.get(orgHash);
    if (!existing) return;
    this.identities.set(orgHash, {
      ...existing,
      active_case_lock_until: null,
      updated_at: new Date().toISOString()
    });
  }
}

export class MemoryBlindVaultRepo implements BlindVaultRepository {
  public readonly cases = new Map<string, BlindVaultRecord>();
  public readonly evidences = new Map<string, BlindEvidenceDoc>();

  async saveBlindCase(record: BlindVaultRecord, evidences: BlindEvidenceDoc[]): Promise<void> {
    if (this.cases.has(record.blind_case_id)) {
      throw new DomainHttpError(409, "CASE_ID_EXISTS", "案件IDが重複しました。もう一度お試しください。");
    }
    this.cases.set(record.blind_case_id, JSON.parse(JSON.stringify(record)) as BlindVaultRecord);
    for (const ev of evidences) {
      this.evidences.set(ev.evidence_id, { ...ev });
    }
  }

  async getBlindCaseStatus(blindCaseId: string): Promise<BlindCasePublicStatus | null> {
    const rec = this.cases.get(blindCaseId);
    if (!rec) return null;
    return {
      blind_case_id: rec.blind_case_id,
      status: rec.status,
      created_date_bucket: rec.created_date_bucket,
      expires_at: rec.expires_at,
      evidence_count: rec.redacted_images.length,
      deterministic_score: rec.deterministic_audit.score,
      deterministic_mode: rec.deterministic_audit.mode,
      lane: rec.deterministic_audit.lane ?? "FOCUSED_REVIEW",
      checks: rec.deterministic_audit.checks,
      flags: rec.deterministic_audit.flags,
      rejection_reasons: rec.rejection_reasons,
      rejection_codes: rec.rejection_codes
    };
  }

  async getBlindCaseRecord(blindCaseId: string): Promise<BlindVaultRecord | null> {
    const rec = this.cases.get(blindCaseId);
    return rec ? (JSON.parse(JSON.stringify(rec)) as BlindVaultRecord) : null;
  }

  async listReviewerQueue(): Promise<ReviewerQueueItem[]> {
    const items: ReviewerQueueItem[] = [];
    for (const rec of this.cases.values()) {
      if (rec.status !== "QUEUED_HUMAN") continue;
      items.push({
        blind_case_id: rec.blind_case_id,
        status: rec.status,
        lane: rec.deterministic_audit.lane ?? "FOCUSED_REVIEW",
        created_date_bucket: rec.created_date_bucket,
        expires_at: rec.expires_at,
        evidence_count: rec.redacted_images.length,
        deterministic_score: rec.deterministic_audit.score,
        flags: rec.deterministic_audit.flags,
        summary_lines: rec.deterministic_audit.summaryLines ?? [],
        recommended_minutes: rec.deterministic_audit.recommendedMinutesForHuman
      });
    }
    return items.sort((a, b) => a.created_date_bucket.localeCompare(b.created_date_bucket));
  }

  async getBlindCaseForReviewer(blindCaseId: string): Promise<ReviewerCaseDetail | null> {
    const rec = this.cases.get(blindCaseId);
    if (!rec) return null;
    const { client_wrapped_identity: _omit, ...safeRecord } = JSON.parse(JSON.stringify(rec)) as BlindVaultRecord;
    const evs: ReviewerCaseDetail["evidences"] = [];
    for (const meta of rec.redacted_images) {
      const ev = this.evidences.get(meta.evidence_id);
      if (ev) {
        evs.push({
          slot_id: meta.slot_id,
          jpeg_b64: ev.jpeg_b64,
          byte_length: meta.byte_length,
          redaction_count: meta.redaction_count
        });
      }
    }
    return { record: safeRecord, evidences: evs };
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
    const rec = this.cases.get(blindCaseId);
    if (!rec) throw new DomainHttpError(404, "CASE_NOT_FOUND", "案件が見つかりません。");
    rec.status = update.status;
    if (update.status === "APPROVED_READY") {
      rec.reviewer_approval = update.reviewer_approval;
    } else {
      rec.rejection_reasons = update.rejection_reasons ?? [];
      rec.rejection_codes = update.rejection_codes ?? [];
      // Immediately purge evidence images upon rejection to minimize retention.
      for (const meta of rec.redacted_images) {
        this.evidences.delete(meta.evidence_id);
      }
      rec.redacted_images = [];
    }
    this.cases.set(blindCaseId, rec);
  }

  async purgeBlindCaseCompletely(blindCaseId: string): Promise<void> {
    const rec = this.cases.get(blindCaseId);
    if (rec) {
      for (const meta of rec.redacted_images) {
        this.evidences.delete(meta.evidence_id);
      }
    }
    for (const key of Array.from(this.evidences.keys())) {
      if (key.startsWith(`${blindCaseId}_`)) {
        this.evidences.delete(key);
      }
    }
    this.cases.delete(blindCaseId);
  }
}

export class MemoryTelemetryVaultRepo implements TelemetryVaultRepository {
  public readonly events: AnonymousTelemetryEvent[] = [];

  async recordTelemetry(event: AnonymousTelemetryEvent): Promise<void> {
    assertTelemetryEventIsNonIdentifying(event);
    this.events.push(JSON.parse(JSON.stringify(event)) as AnonymousTelemetryEvent);
  }

  async getTelemetrySummary(): Promise<TelemetrySummary> {
    const byOutcome: Record<string, number> = {};
    const byIndustryRaw: Record<string, number> = {};
    for (const ev of this.events) {
      byOutcome[ev.outcome] = (byOutcome[ev.outcome] ?? 0) + 1;
      byIndustryRaw[ev.industry_coarse] = (byIndustryRaw[ev.industry_coarse] ?? 0) + 1;
    }
    // Enforce k-anonymity (k >= 10) on external industry breakdown.
    const byIndustryKSafe: Record<string, number> = {};
    for (const [k, v] of Object.entries(byIndustryRaw)) {
      if (v >= 10) byIndustryKSafe[k] = v;
    }
    return {
      total_events: this.events.length,
      by_outcome: byOutcome,
      by_industry_k_safe: byIndustryKSafe
    };
  }
}

export class MemoryTurnstileStore implements TurnstileStore {
  private readonly consumed = new Map<string, number>();

  async consumeTokenOnce(tokenHash: string, _action: string, ttlMs: number): Promise<boolean> {
    const now = Date.now();
    const exp = this.consumed.get(tokenHash);
    if (exp && exp > now) return false;
    this.consumed.set(tokenHash, now + ttlMs);
    return true;
  }
}

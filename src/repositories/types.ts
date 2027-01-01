import { PreScoreReport } from "../domain/deterministicScorer";
import { HybridSignedManifest, HybridSigningKeyPair } from "../domain/hybridPqcSigner";
import { WrappedIdentityEnvelope } from "../domain/pickupCrypto";
import { ScrubbedAssessmentPayload } from "../domain/scrubber";
import { AnonymousTelemetryEvent } from "../domain/telemetryExtractor";

export type BlindCaseStatus =
  | "QUEUED_AI"
  | "AUTO_REJECTED"
  | "QUEUED_HUMAN"
  | "REJECTED"
  | "APPROVED_READY"
  | "PURGED";

export type EvidenceSlotId = "ev_mfa" | "ev_backup" | "ev_endpoint" | "ev_router";

export interface ReviewerProfile {
  email: string;
  name: string;
  expertId: string;
}

export interface TurnstileRuntimeConfig {
  siteKey: string;
  secretKey: string;
  isTestKey: boolean;
}

export interface ReviewerApprovalManifest extends Record<string, unknown> {
  blindCaseId: string;
  decision: "APPROVE";
  confirmedDate: string;
  reviewerName: string;
  reviewerExpertId: string;
  ruleDictionaryVersion: string;
  scrubbedPayloadSha256: string;
}

/**
 * Vault A record (scs-vault-a-identity).
 * STRICTLY FORBIDDEN: blind_case_id, answers, evidence, scores, risk flags.
 */
export interface IdentityVaultRecord {
  org_hash: string;
  corporate_number: string;
  org_name: string;
  hq_location: string;
  representative_title: string;
  representative_name: string;
  verified_email: string;
  submitter_uid: string;
  active_case_lock_until: string | null;
  submit_count_24h: number;
  window_start_at: string;
  created_at: string;
  updated_at: string;
}

export interface LockRollbackSnapshot {
  existed: boolean;
  previous?: IdentityVaultRecord;
}

export interface IdentityVaultRepository {
  getOrCreateCorpPepper(): Promise<Buffer>;
  getOrCreateHybridSigningKeys(): Promise<HybridSigningKeyPair>;
  getReviewerProfileIfAllowed(email: string): Promise<ReviewerProfile | null>;
  getTurnstileRuntimeConfig(): Promise<TurnstileRuntimeConfig | null>;
  tryConsumeMonthlyAiQuota(monthBucket: string, maxCalls: number): Promise<boolean>;
  checkAndAcquireOrgLock(input: {
    org_hash: string;
    corporate_number: string;
    org_name: string;
    hq_location: string;
    representative_title: string;
    representative_name: string;
    verified_email: string;
    submitter_uid: string;
    now: Date;
  }): Promise<LockRollbackSnapshot>;
  rollbackOrgLock(orgHash: string, snapshot: LockRollbackSnapshot): Promise<void>;
  releaseOrgLock(orgHash: string): Promise<void>;
}

/**
 * Vault B record (scs-vault-b-blind).
 * STRICTLY FORBIDDEN: org_name, corporate_number, verified_email, org_hash, submitter_uid, IP.
 */
export interface BlindEvidenceMeta {
  evidence_id: string;
  slot_id: EvidenceSlotId;
  redaction_count: number;
  user_confirmed_no_pii: boolean;
  byte_length: number;
  width: number;
  height: number;
  sha256: string;
}

export interface BlindEvidenceDoc {
  evidence_id: string;
  blind_case_id: string;
  slot_id: EvidenceSlotId;
  jpeg_b64: string;
  sha256: string;
  expires_at: string;
}

export interface BlindVaultRecord {
  blind_case_id: string;
  created_date_bucket: string; // YYYY-MM-DD only to prevent timestamp correlation
  expires_at: string;
  status: BlindCaseStatus;
  rule_dictionary_version: string;
  applicable_count?: number;
  na_criteria_ids?: string[];
  scrubbed_payload: ScrubbedAssessmentPayload;
  redacted_images: BlindEvidenceMeta[];
  client_wrapped_identity: WrappedIdentityEnvelope;
  deterministic_audit: PreScoreReport;
  reviewer_approval?: HybridSignedManifest<ReviewerApprovalManifest>;
  rejection_reasons?: string[];
  rejection_codes?: string[];
}

export interface BlindCasePublicStatus {
  blind_case_id: string;
  status: BlindCaseStatus;
  created_date_bucket: string;
  expires_at: string;
  evidence_count: number;
  deterministic_score: number;
  deterministic_mode: string;
  lane: string;
  checks: Array<{ id: string; ok: boolean; detail: string }>;
  flags: string[];
  rejection_reasons?: string[];
  rejection_codes?: string[];
}

export interface ReviewerQueueItem {
  blind_case_id: string;
  status: BlindCaseStatus;
  lane: string;
  created_date_bucket: string;
  expires_at: string;
  evidence_count: number;
  deterministic_score: number;
  flags: string[];
  summary_lines: string[];
  recommended_minutes: number;
}

export interface ReviewerCaseDetail {
  record: Omit<BlindVaultRecord, "client_wrapped_identity">;
  evidences: Array<{ slot_id: EvidenceSlotId; jpeg_b64: string; byte_length: number; redaction_count: number }>;
}

export interface BlindVaultRepository {
  saveBlindCase(record: BlindVaultRecord, evidences: BlindEvidenceDoc[]): Promise<void>;
  getBlindCaseStatus(blindCaseId: string): Promise<BlindCasePublicStatus | null>;
  getBlindCaseRecord(blindCaseId: string): Promise<BlindVaultRecord | null>;
  listReviewerQueue(): Promise<ReviewerQueueItem[]>;
  getBlindCaseForReviewer(blindCaseId: string): Promise<ReviewerCaseDetail | null>;
  saveReviewerDecision(
    blindCaseId: string,
    update: {
      status: "APPROVED_READY" | "REJECTED";
      reviewer_approval?: HybridSignedManifest<ReviewerApprovalManifest>;
      rejection_reasons?: string[];
      rejection_codes?: string[];
    }
  ): Promise<void>;
  purgeBlindCaseCompletely(blindCaseId: string): Promise<void>;
}

/**
 * Vault C record (scs-vault-c-telemetry).
 * Permanent k-anonymized ASCII-only statistical corpus. ZERO PII, ZERO join keys.
 */
export interface TelemetrySummary {
  total_events: number;
  by_outcome: Record<string, number>;
  by_industry_k_safe: Record<string, number>;
}

export interface TelemetryVaultRepository {
  recordTelemetry(event: AnonymousTelemetryEvent): Promise<void>;
  getTelemetrySummary(): Promise<TelemetrySummary>;
}

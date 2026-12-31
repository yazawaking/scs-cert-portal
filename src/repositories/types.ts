import { PreScoreReport } from "../domain/deterministicScorer";
import { WrappedIdentityEnvelope } from "../domain/pickupCrypto";
import { ScrubbedAssessmentPayload } from "../domain/scrubber";

export type BlindCaseStatus =
  | "QUEUED_AI"
  | "AUTO_REJECTED"
  | "QUEUED_HUMAN"
  | "APPROVED_READY"
  | "PURGED";

export type EvidenceSlotId = "ev_mfa" | "ev_backup" | "ev_endpoint" | "ev_router";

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
  scrubbed_payload: ScrubbedAssessmentPayload;
  redacted_images: BlindEvidenceMeta[];
  client_wrapped_identity: WrappedIdentityEnvelope;
  deterministic_audit: PreScoreReport;
}

export interface BlindCasePublicStatus {
  blind_case_id: string;
  status: BlindCaseStatus;
  created_date_bucket: string;
  expires_at: string;
  evidence_count: number;
  deterministic_score: number;
  deterministic_mode: string;
  checks: Array<{ id: string; ok: boolean; detail: string }>;
  flags: string[];
}

export interface BlindVaultRepository {
  saveBlindCase(record: BlindVaultRecord, evidences: BlindEvidenceDoc[]): Promise<void>;
  getBlindCaseStatus(blindCaseId: string): Promise<BlindCasePublicStatus | null>;
}

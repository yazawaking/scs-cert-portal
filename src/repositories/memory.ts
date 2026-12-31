import crypto from "node:crypto";
import { DomainHttpError } from "../domain/handoffValidator";
import { TurnstileStore } from "../domain/turnstile";
import {
  BlindCasePublicStatus,
  BlindEvidenceDoc,
  BlindVaultRecord,
  BlindVaultRepository,
  IdentityVaultRecord,
  IdentityVaultRepository,
  LockRollbackSnapshot
} from "./types";

const DAY_MS = 24 * 60 * 60 * 1000;
const LOCK_DURATION_MS = 14 * DAY_MS;

export class MemoryIdentityVaultRepo implements IdentityVaultRepository {
  public readonly identities = new Map<string, IdentityVaultRecord>();
  private pepper: Buffer;

  constructor(pepper?: Buffer) {
    this.pepper = pepper ?? crypto.randomBytes(32);
  }

  async getOrCreateCorpPepper(): Promise<Buffer> {
    return this.pepper;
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
        org_hash: input.org_hash,
        corporate_number: input.corporate_number,
        org_name: input.org_name,
        hq_location: input.hq_location,
        representative_title: input.representative_title,
        representative_name: input.representative_name,
        verified_email: input.verified_email,
        submitter_uid: input.submitter_uid,
        active_case_lock_until: lockUntilIso,
        submit_count_24h: currentCount + 1,
        window_start_at: windowStart,
        created_at: existing.created_at,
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
      checks: rec.deterministic_audit.checks,
      flags: rec.deterministic_audit.flags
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

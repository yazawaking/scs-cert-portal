import crypto from "node:crypto";
import { Firestore, getFirestore } from "firebase-admin/firestore";
import { App } from "firebase-admin/app";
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

export const VAULT_A_DB_ID = "scs-vault-a-identity";
export const VAULT_B_DB_ID = "scs-vault-b-blind";

const DAY_MS = 24 * 60 * 60 * 1000;
const LOCK_DURATION_MS = 14 * DAY_MS;

function isAlreadyExistsError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const e = err as { code?: number | string; message?: string };
  return e.code === 6 || e.code === "already-exists" || /ALREADY_EXISTS|already exists/i.test(String(e.message ?? ""));
}

/**
 * Physically separated Vault A adapter (scs-vault-a-identity).
 * Stores ONLY corporate identity locks and CSPRNG server pepper.
 * NEVER stores blind_case_id or security assessment data.
 */
export class FirestoreVaultARepo implements IdentityVaultRepository {
  private readonly db: Firestore;
  private cachedPepper: Buffer | null = null;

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
}

/**
 * Physically separated Vault B adapter (scs-vault-b-blind).
 * Stores ONLY anonymous scrubbed cases, separate JPEG evidence docs (<=180KB),
 * and single-use Turnstile consumption hashes.
 */
export class FirestoreVaultBRepo implements BlindVaultRepository, TurnstileStore {
  private readonly db: Firestore;

  constructor(adminApp: App, databaseId: string = VAULT_B_DB_ID) {
    this.db = getFirestore(adminApp, databaseId);
  }

  async saveBlindCase(record: BlindVaultRecord, evidences: BlindEvidenceDoc[]): Promise<void> {
    const caseRef = this.db.collection("blind_cases").doc(record.blind_case_id);
    // Reserve blind_case_id atomically before saving evidence docs.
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
      // Compensate partially saved case doc if an evidence write fails.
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
      checks: Array.isArray(rec.deterministic_audit?.checks) ? rec.deterministic_audit.checks : [],
      flags: Array.isArray(rec.deterministic_audit?.flags) ? rec.deterministic_audit.flags : []
    };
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

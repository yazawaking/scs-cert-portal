import crypto from "node:crypto";
import { App } from "firebase-admin/app";
import { Firestore, getFirestore } from "firebase-admin/firestore";
import { aggregatePdcaBacklog, PdcaSignalV3, PublicPdcaBacklog } from "../domain/pdcaFeedback";
import { BenchmarkSummary, computeBenchmarks, TelemetryEventV3 } from "../domain/telemetryV3";
import { TelemetryAndPdcaRepository } from "./types";

export const VAULT_C_DB_ID = "scs-vault-c-telemetry";

function isAlreadyExistsError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const e = err as { code?: number | string; message?: string };
  return e.code === 6 || e.code === "already-exists" || /ALREADY_EXISTS|already exists/i.test(String(e.message ?? ""));
}

/**
 * Zero-Auth, Zero-PII Vault C adapter (scs-vault-c-telemetry).
 * Stores ONLY ASCII anonymous telemetry events, structured PDCA signals, and PoW replay hashes.
 */
export class FirestoreVaultCRepo implements TelemetryAndPdcaRepository {
  private readonly db: Firestore;

  constructor(adminApp: App, databaseId: string = VAULT_C_DB_ID) {
    this.db = getFirestore(adminApp, databaseId);
  }

  async consumePowOnce(powHash: string, ttlMs: number): Promise<boolean> {
    const ref = this.db.collection("pow_consumptions").doc(powHash);
    const now = Date.now();
    try {
      await ref.create({
        pow_hash: powHash,
        expires_at: new Date(now + ttlMs).toISOString()
      });
      return true;
    } catch (err) {
      if (isAlreadyExistsError(err)) return false;
      throw err;
    }
  }

  async recordTelemetry(event: TelemetryEventV3): Promise<void> {
    await this.db.collection("telemetry_events").doc(crypto.randomUUID()).create(event);
  }

  async getBenchmarkSummary(): Promise<BenchmarkSummary> {
    const snap = await this.db.collection("telemetry_events").limit(1000).get();
    const events: TelemetryEventV3[] = [];
    for (const doc of snap.docs) {
      const d = doc.data();
      if (d?.schema_version === "telemetry-v3") {
        events.push(d as TelemetryEventV3);
      }
    }
    return computeBenchmarks(events, 5);
  }

  async recordPdcaSignal(signal: PdcaSignalV3): Promise<void> {
    await this.db.collection("pdca_signals").doc(crypto.randomUUID()).create(signal);
  }

  async getPublicPdcaBacklog(): Promise<PublicPdcaBacklog> {
    const snap = await this.db.collection("pdca_signals").limit(1000).get();
    const signals: PdcaSignalV3[] = [];
    for (const doc of snap.docs) {
      const d = doc.data();
      if (d?.schema_version === "pdca-v3") {
        signals.push(d as PdcaSignalV3);
      }
    }
    return aggregatePdcaBacklog(signals);
  }
}

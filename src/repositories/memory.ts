import { aggregatePdcaBacklog, PdcaSignalV3, PublicPdcaBacklog } from "../domain/pdcaFeedback";
import { BenchmarkSummary, computeBenchmarks, TelemetryEventV3 } from "../domain/telemetryV3";
import { TelemetryAndPdcaRepository } from "./types";

export class MemoryVaultCRepo implements TelemetryAndPdcaRepository {
  public readonly telemetryEvents: TelemetryEventV3[] = [];
  public readonly pdcaSignals: PdcaSignalV3[] = [];
  private readonly powConsumed = new Map<string, number>();

  async consumePowOnce(powHash: string, ttlMs: number): Promise<boolean> {
    const now = Date.now();
    const exp = this.powConsumed.get(powHash);
    if (exp && exp > now) return false;
    this.powConsumed.set(powHash, now + ttlMs);
    return true;
  }

  async recordTelemetry(event: TelemetryEventV3): Promise<void> {
    this.telemetryEvents.push(JSON.parse(JSON.stringify(event)) as TelemetryEventV3);
  }

  async getBenchmarkSummary(): Promise<BenchmarkSummary> {
    return computeBenchmarks(this.telemetryEvents, 5);
  }

  async recordPdcaSignal(signal: PdcaSignalV3): Promise<void> {
    this.pdcaSignals.push(JSON.parse(JSON.stringify(signal)) as PdcaSignalV3);
  }

  async getPublicPdcaBacklog(): Promise<PublicPdcaBacklog> {
    return aggregatePdcaBacklog(this.pdcaSignals);
  }
}

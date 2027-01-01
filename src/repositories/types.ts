import { PdcaSignalV3, PublicPdcaBacklog } from "../domain/pdcaFeedback";
import { PowReplayStore } from "../domain/pow";
import { BenchmarkSummary, TelemetryEventV3 } from "../domain/telemetryV3";

export interface TelemetryAndPdcaRepository extends PowReplayStore {
  recordTelemetry(event: TelemetryEventV3): Promise<void>;
  getBenchmarkSummary(): Promise<BenchmarkSummary>;
  recordPdcaSignal(signal: PdcaSignalV3): Promise<void>;
  getPublicPdcaBacklog(): Promise<PublicPdcaBacklog>;
}

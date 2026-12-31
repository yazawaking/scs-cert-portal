import { ScrubbedAssessmentPayload } from "./scrubber";

export interface EvidenceAuditSummary {
  slot_id: "ev_mfa" | "ev_backup" | "ev_endpoint" | "ev_router";
  byte_length: number;
  width: number;
  height: number;
  redaction_count: number;
  user_confirmed_no_pii: boolean;
  stripped_segments: number;
}

export interface PreScoreReport {
  mode: "MODE_0_DETERMINISTIC_ZERO_COST";
  score: number;
  status: "QUEUED_HUMAN" | "AUTO_REJECTED";
  checks: Array<{ id: string; ok: boolean; detail: string }>;
  flags: string[];
  recommendedMinutesForHuman: number;
}

/**
 * Port interface allowing future plug-in of zero-data-retention AI pre-scorers
 * (e.g. AWS Bedrock ap-northeast-1 / Vertex AI asia-northeast1) without altering core flow.
 * Free-tier training-enabled LLM APIs MUST NEVER be wired here.
 */
export interface PreScorerPort {
  score(
    scrubbed: ScrubbedAssessmentPayload,
    evidences: EvidenceAuditSummary[],
    meta: { applicableCount: number; clearedCount: number; naCount: number }
  ): Promise<PreScoreReport>;
}

const REQUIRED_SLOTS: ReadonlyArray<"ev_mfa" | "ev_backup" | "ev_endpoint"> = [
  "ev_mfa",
  "ev_backup",
  "ev_endpoint"
];

export class DeterministicZeroCostPreScorer implements PreScorerPort {
  async score(
    scrubbed: ScrubbedAssessmentPayload,
    evidences: EvidenceAuditSummary[],
    meta: { applicableCount: number; clearedCount: number; naCount: number }
  ): Promise<PreScoreReport> {
    const checks: Array<{ id: string; ok: boolean; detail: string }> = [];
    const flags: string[] = [];
    let score = 0;

    // 1. All applicable criteria cleared (40 pts)
    const allCleared = meta.applicableCount > 0 && meta.clearedCount === meta.applicableCount;
    checks.push({
      id: "criteria_coverage",
      ok: allCleared,
      detail: `適用基準クリア ${meta.clearedCount}/${meta.applicableCount}（免除 ${meta.naCount}）`
    });
    if (allCleared) score += 40;
    else flags.push("INCOMPLETE_CRITERIA");

    // 2. Required 3 evidence slots present (30 pts)
    const presentSlots = new Set(evidences.map((e) => e.slot_id));
    const missingSlots = REQUIRED_SLOTS.filter((s) => !presentSlots.has(s));
    const slotsOk = missingSlots.length === 0;
    checks.push({
      id: "required_evidences",
      ok: slotsOk,
      detail: slotsOk
        ? `必須証跡3点確認済（提出計 ${evidences.length} 点）`
        : `必須証跡が不足しています: ${missingSlots.join(", ")}`
    });
    if (slotsOk) score += 30;
    else flags.push("MISSING_REQUIRED_EVIDENCE");

    // 3. Redaction attestation on all submitted images (20 pts)
    const attestationOk =
      evidences.length > 0 &&
      evidences.every((e) => e.redaction_count >= 1 || e.user_confirmed_no_pii === true);
    checks.push({
      id: "redaction_attestation",
      ok: attestationOk,
      detail: attestationOk
        ? "全証跡で黒塗りまたは個人情報なし確認を実施済"
        : "黒塗り未実施かつ確認チェック未了の証跡があります"
    });
    if (attestationOk) score += 20;
    else flags.push("MISSING_REDACTION_ATTESTATION");

    // 4. Consistency heuristics (10 pts)
    const env = scrubbed.env;
    const hasCustomNotes = Object.keys(scrubbed.customAnswersScrubbed).length;
    const hasRouterSlot = presentSlots.has("ev_router");
    const consistencyOk = Boolean(env.cloudSuite && env.endpointOs);
    checks.push({
      id: "environment_consistency",
      ok: consistencyOk,
      detail: consistencyOk
        ? `環境プロファイル整合OK（補足記述 ${hasCustomNotes} 件・ルータ証跡 ${hasRouterSlot ? "あり" : "任意未提出"}）`
        : "IT環境プロファイルが不完全です"
    });
    if (consistencyOk) score += 10;
    else flags.push("INCOMPLETE_ENV_PROFILE");

    const blocking = !allCleared || !slotsOk || !attestationOk;
    return {
      mode: "MODE_0_DETERMINISTIC_ZERO_COST",
      score,
      status: blocking ? "AUTO_REJECTED" : "QUEUED_HUMAN",
      checks,
      flags,
      recommendedMinutesForHuman: hasRouterSlot ? 1 : 2
    };
  }
}

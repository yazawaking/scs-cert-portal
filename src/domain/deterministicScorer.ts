import { ScrubbedAssessmentPayload } from "./scrubber";

export interface EvidenceAuditSummary {
  slot_id: "ev_mfa" | "ev_backup" | "ev_endpoint" | "ev_router";
  byte_length: number;
  width: number;
  height: number;
  redaction_count: number;
  user_confirmed_no_pii: boolean;
  stripped_segments: number;
  sha256: string;
}

export interface PreScoreReport {
  mode: "MODE_0_DETERMINISTIC_ZERO_COST" | "STAGE_2_ZDR_MULTIMODAL_AI";
  score: number;
  status: "QUEUED_HUMAN" | "AUTO_REJECTED";
  lane: "FAST_TRACK" | "FOCUSED_REVIEW" | "AUTO_REJECTED";
  checks: Array<{ id: string; ok: boolean; detail: string }>;
  flags: string[];
  summaryLines: string[];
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
    meta: { applicableCount: number; clearedCount: number; naCount: number; monthBucket?: string }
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
    let hardReject = false;

    // 1. All applicable criteria cleared (35 pts)
    const allCleared = meta.applicableCount > 0 && meta.clearedCount === meta.applicableCount;
    checks.push({
      id: "criteria_coverage",
      ok: allCleared,
      detail: `適用基準クリア ${meta.clearedCount}/${meta.applicableCount}（免除 ${meta.naCount}）`
    });
    if (allCleared) score += 35;
    else {
      flags.push("INCOMPLETE_CRITERIA");
      hardReject = true;
    }

    // 2. Required 3 evidence slots present (20 pts)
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
    if (slotsOk) score += 20;
    else {
      flags.push("MISSING_REQUIRED_EVIDENCE");
      hardReject = true;
    }

    // 3. Redaction attestation on all submitted images (15 pts)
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
    if (attestationOk) score += 15;
    else {
      flags.push("MISSING_REDACTION_ATTESTATION");
      hardReject = true;
    }

    // 4. Duplicate image SHA-256 anti-gaming check (10 pts)
    const hashes = evidences.map((e) => e.sha256).filter(Boolean);
    const dupHashDetected = hashes.length > 1 && new Set(hashes).size !== hashes.length;
    checks.push({
      id: "image_uniqueness",
      ok: !dupHashDetected,
      detail: dupHashDetected
        ? "異なる証跡スロットに同一画像が使い回されています"
        : "全証跡画像のユニーク性OK（重複ハッシュなし）"
    });
    if (!dupHashDetected) score += 10;
    else {
      flags.push("IMAGE_DUPLICATE_HASH");
      hardReject = true;
    }

    // 5. Minimum image dimension check (10 pts)
    const tinyDetected = evidences.some(
      (e) => (e.width > 0 && e.width < 120) || (e.height > 0 && e.height < 90)
    );
    checks.push({
      id: "image_dimensions",
      ok: !tinyDetected,
      detail: tinyDetected
        ? "証跡画像の解像度が小さすぎます（120×90px以上が必要）"
        : "全証跡画像の解像度チェックOK"
    });
    if (!tinyDetected) score += 10;
    else {
      flags.push("IMAGE_TOO_SMALL");
      hardReject = true;
    }

    // 6. Cross-criterion contradiction & boilerplate copy-paste check (10 pts)
    const env = scrubbed.env;
    const customValues = Object.values(scrubbed.customAnswersScrubbed)
      .map((v) => String(v ?? "").trim())
      .filter((v) => v.length >= 10);
    const valCounts = new Map<string, number>();
    for (const v of customValues) valCounts.set(v, (valCounts.get(v) ?? 0) + 1);
    const boilerplateDetected = Array.from(valCounts.values()).some((cnt) => cnt >= 3);

    const onpremContradiction =
      env.serverInfra === "NO_ONPREM_SERVER" &&
      customValues.some((t) => /(オンプレミス|物理サーバ|社内設置サーバ|Active\s*Directoryサーバ)/i.test(t));

    if (boilerplateDetected) {
      flags.push("BOILERPLATE_DUPLICATE_ANSWERS");
      hardReject = true;
    }
    if (onpremContradiction) {
      flags.push("ENV_CONTRADICTION_ONPREM");
    }

    const consistencyOk = Boolean(env.cloudSuite && env.endpointOs) && !boilerplateDetected && !onpremContradiction;
    checks.push({
      id: "environment_consistency",
      ok: consistencyOk,
      detail: boilerplateDetected
        ? "複数の評価基準に同一の定型文が重複入力されています"
        : onpremContradiction
        ? "IT環境選択（オンプレなし）と補足記述に確認推奨箇所があります"
        : `環境プロファイル整合OK（補足記述 ${Object.keys(scrubbed.customAnswersScrubbed).length} 件）`
    });
    if (consistencyOk) score += 10;
    else if (!env.cloudSuite || !env.endpointOs) flags.push("INCOMPLETE_ENV_PROFILE");

    const lane: PreScoreReport["lane"] = hardReject
      ? "AUTO_REJECTED"
      : onpremContradiction || !presentSlots.has("ev_router")
      ? "FOCUSED_REVIEW"
      : "FAST_TRACK";

    const summaryLines = [
      `適用基準 ${meta.clearedCount}/${meta.applicableCount} クリア（免除 ${meta.naCount}）`,
      `環境構成: ${String(env.cloudSuite ?? "-")} / ${String(env.endpointOs ?? "-")} / 証跡 ${evidences.length}枚`,
      hardReject
        ? `自動差戻し検知: ${flags.join(", ")}`
        : onpremContradiction
        ? "要確認: IT環境（オンプレなし）と補足記述の整合を確認してください"
        : "異常検知なし: 画像3点の確認のみで迅速承認可能"
    ];

    return {
      mode: "MODE_0_DETERMINISTIC_ZERO_COST",
      score,
      status: hardReject ? "AUTO_REJECTED" : "QUEUED_HUMAN",
      lane,
      checks,
      flags,
      summaryLines,
      recommendedMinutesForHuman: lane === "FAST_TRACK" ? 1 : 2
    };
  }
}

export interface MonthlyAiQuotaStore {
  tryConsumeMonthlyAiQuota(monthBucket: string, maxCalls: number): Promise<boolean>;
}

/**
 * Hard monthly cost circuit breaker wrapping an optional Stage 2 ZDR AI pre-scorer.
 * Falls back gracefully to Stage 1 (¥0) once monthly quota (default 1,000 calls <= ¥300/mo) is hit.
 */
export class CircuitBreakerPreScorer implements PreScorerPort {
  private readonly stage1: DeterministicZeroCostPreScorer;
  private readonly stage2Ai?: PreScorerPort;
  private readonly quotaStore: MonthlyAiQuotaStore;
  private readonly maxCallsPerMonth: number;

  constructor(params: {
    stage1?: DeterministicZeroCostPreScorer;
    stage2Ai?: PreScorerPort;
    quotaStore: MonthlyAiQuotaStore;
    maxCallsPerMonth?: number;
  }) {
    this.stage1 = params.stage1 ?? new DeterministicZeroCostPreScorer();
    this.stage2Ai = params.stage2Ai;
    this.quotaStore = params.quotaStore;
    this.maxCallsPerMonth = params.maxCallsPerMonth ?? 1000;
  }

  async score(
    scrubbed: ScrubbedAssessmentPayload,
    evidences: EvidenceAuditSummary[],
    meta: { applicableCount: number; clearedCount: number; naCount: number; monthBucket?: string }
  ): Promise<PreScoreReport> {
    const s1 = await this.stage1.score(scrubbed, evidences, meta);
    // Reject obvious junk at Stage 1 without spending AI budget.
    if (s1.status === "AUTO_REJECTED" || !this.stage2Ai) {
      return s1;
    }
    const monthBucket = meta.monthBucket ?? new Date().toISOString().slice(0, 7);
    const allowed = await this.quotaStore.tryConsumeMonthlyAiQuota(monthBucket, this.maxCallsPerMonth);
    if (!allowed) {
      return {
        ...s1,
        flags: [...s1.flags, "CIRCUIT_BREAKER_FALLBACK_STAGE1"],
        lane: "FOCUSED_REVIEW",
        summaryLines: [...s1.summaryLines, "月次AI予算上限に到達したためStage 1（¥0）で人間確認レーンへ送付"]
      };
    }
    return this.stage2Ai.score(scrubbed, evidences, meta);
  }
}

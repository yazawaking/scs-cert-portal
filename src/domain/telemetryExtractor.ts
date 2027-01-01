import { DomainHttpError } from "./handoffValidator";

export const INDUSTRY_COARSE_VALUES = [
  "MANUFACTURING",
  "IT_SOFTWARE",
  "CONSTRUCTION",
  "LOGISTICS",
  "WHOLESALE_RETAIL",
  "MEDICAL_WELFARE",
  "SERVICES",
  "OTHER",
  "UNSPECIFIED"
] as const;

export const EMPLOYEE_BAND_VALUES = [
  "1-20",
  "21-50",
  "51-100",
  "101-300",
  "301+",
  "UNSPECIFIED"
] as const;

export const REGION_BLOCK_VALUES = [
  "HOKKAIDO_TOHOKU",
  "KANTO",
  "CHUBU",
  "KINKI",
  "CHUGOKU_SHIKOKU",
  "KYUSHU_OKINAWA",
  "UNSPECIFIED"
] as const;

export type IndustryCoarse = (typeof INDUSTRY_COARSE_VALUES)[number];
export type EmployeeBand = (typeof EMPLOYEE_BAND_VALUES)[number];
export type RegionBlock = (typeof REGION_BLOCK_VALUES)[number];

export interface CoarseOrgProfile {
  industry_coarse: IndustryCoarse;
  employee_band: EmployeeBand;
  region_block: RegionBlock;
}

export interface AnonymousTelemetryEvent {
  schema_version: "telemetry-v1";
  month_bucket: string; // YYYY-MM only
  industry_coarse: IndustryCoarse;
  employee_band: EmployeeBand;
  region_block: RegionBlock;
  it_stack: {
    cloudSuite: string;
    endpointOs: string;
    networkBoundary: string;
    serverInfra: string;
    hasInHouseDev: string;
  };
  applicable_count: number;
  na_criteria_ids: string[];
  stage1_flags: string[];
  rejection_tags: string[];
  outcome: "APPROVED" | "REJECTED" | "AUTO_REJECTED";
}

const ASCII_ENUM_RE = /^[A-Z0-9_+.-]{1,48}$/;
const CRITERION_ID_RE = /^[1-7]-[0-9]-[0-9]-[0-9]$/;
const MONTH_BUCKET_RE = /^[0-9]{4}-(0[1-9]|1[0-2])$/;

export function normalizeCoarseProfile(company: Record<string, unknown>): CoarseOrgProfile {
  const indRaw = String(company.industry_coarse ?? "UNSPECIFIED").trim().toUpperCase();
  const empRaw = String(company.employee_band ?? "UNSPECIFIED").trim().toUpperCase();
  const regRaw = String(company.region_block ?? "UNSPECIFIED").trim().toUpperCase();

  return {
    industry_coarse: (INDUSTRY_COARSE_VALUES as readonly string[]).includes(indRaw)
      ? (indRaw as IndustryCoarse)
      : "UNSPECIFIED",
    employee_band: (EMPLOYEE_BAND_VALUES as readonly string[]).includes(empRaw)
      ? (empRaw as EmployeeBand)
      : "UNSPECIFIED",
    region_block: (REGION_BLOCK_VALUES as readonly string[]).includes(regRaw)
      ? (regRaw as RegionBlock)
      : "UNSPECIFIED"
  };
}

function sanitizeAsciiTag(value: unknown, fallback = "UNSPECIFIED"): string {
  const s = String(value ?? fallback).trim().toUpperCase();
  return ASCII_ENUM_RE.test(s) ? s : fallback;
}

/**
 * Extracts strictly non-identifying statistical features for Vault C.
 * Zero org names, zero corp numbers, zero emails, zero free text, zero join keys.
 */
export function buildAnonymousTelemetryEvent(input: {
  now: Date;
  coarseProfile: CoarseOrgProfile;
  env: Record<string, unknown>;
  applicableCount: number;
  naCriteriaIds: string[];
  stage1Flags: string[];
  rejectionTags?: string[];
  outcome: "APPROVED" | "REJECTED" | "AUTO_REJECTED";
}): AnonymousTelemetryEvent {
  const monthBucket = input.now.toISOString().slice(0, 7);
  const event: AnonymousTelemetryEvent = {
    schema_version: "telemetry-v1",
    month_bucket: monthBucket,
    industry_coarse: input.coarseProfile.industry_coarse,
    employee_band: input.coarseProfile.employee_band,
    region_block: input.coarseProfile.region_block,
    it_stack: {
      cloudSuite: sanitizeAsciiTag(input.env.cloudSuite),
      endpointOs: sanitizeAsciiTag(input.env.endpointOs),
      networkBoundary: sanitizeAsciiTag(input.env.networkBoundary),
      serverInfra: sanitizeAsciiTag(input.env.serverInfra),
      hasInHouseDev: sanitizeAsciiTag(input.env.hasInHouseDev)
    },
    applicable_count: Math.max(0, Math.min(200, Math.trunc(input.applicableCount))),
    na_criteria_ids: input.naCriteriaIds.filter((c) => CRITERION_ID_RE.test(c)).slice(0, 81),
    stage1_flags: input.stage1Flags.map((f) => sanitizeAsciiTag(f, "FLAG_OTHER")).slice(0, 20),
    rejection_tags: (input.rejectionTags ?? []).map((f) => sanitizeAsciiTag(f, "REJECT_OTHER")).slice(0, 20),
    outcome: input.outcome
  };
  assertTelemetryEventIsNonIdentifying(event);
  return event;
}

export function assertTelemetryEventIsNonIdentifying(event: AnonymousTelemetryEvent): void {
  if (!MONTH_BUCKET_RE.test(event.month_bucket)) {
    throw new DomainHttpError(500, "INVALID_TELEMETRY", "Invalid month_bucket in telemetry.");
  }
  const serialized = JSON.stringify(event);
  // Fail-closed: Vault C strictly allows ASCII structural tokens only (zero Japanese text / PII).
  if (/[^\x20-\x7E]/.test(serialized)) {
    throw new DomainHttpError(500, "TELEMETRY_NON_ASCII_BLOCKED", "Non-ASCII content blocked from Vault C.");
  }
  if (serialized.includes("@") || serialized.includes("CASE-") || serialized.includes("org_hash")) {
    throw new DomainHttpError(500, "TELEMETRY_PII_BLOCKED", "Identifying marker blocked from Vault C.");
  }
}

export const REJECTION_REASON_PRESETS: ReadonlyArray<{ code: string; label: string }> = [
  { code: "MFA_EVIDENCE_UNCLEAR", label: "① 多要素認証（MFA）画面で全社有効化が確認できませんでした" },
  { code: "BACKUP_EVIDENCE_UNCLEAR", label: "② バックアップの自動取得・分離保管が確認できませんでした" },
  { code: "ENDPOINT_EVIDENCE_UNCLEAR", label: "③ 端末保護（マルウェア対策/EDR）の有効状態が確認できませんでした" },
  { code: "UNREDACTED_PII_DETECTED", label: "個人情報・社名・メールアドレスの黒塗り漏れが検出されました（修正して再提出してください）" },
  { code: "ANSWER_ENV_MISMATCH", label: "IT環境選択と補足回答内容に整合しない箇所があります" }
];

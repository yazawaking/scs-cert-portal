import fs from "node:fs";
import path from "node:path";
import { DomainHttpError } from "./errors";

export const INDUSTRY_V3_VALUES = [
  "AUTO_TRANSPORT",
  "MACHINERY_METAL",
  "ELECTRONICS_PRECISION",
  "CHEMICAL_MATERIAL",
  "FOOD_DAILY",
  "CONSTRUCTION_FACILITY",
  "IT_SAAS",
  "TELECOM_MEDIA",
  "LOGISTICS_WAREHOUSE",
  "WHOLESALE_TRADING",
  "RETAIL_EC",
  "MEDICAL_WELFARE",
  "FINANCE_INSURANCE",
  "PRO_SERVICES",
  "PUBLIC_EDUCATION",
  "OTHER"
] as const;

export const EMPLOYEE_BAND_V3_VALUES = [
  "1-10",
  "11-20",
  "21-50",
  "51-100",
  "101-300",
  "301+"
] as const;

export const SUPPLY_TIER_V3_VALUES = [
  "PRIME_BUYER",
  "TIER_1",
  "TIER_2_PLUS",
  "INDEPENDENT"
] as const;

export const REGION_BLOCK_V3_VALUES = [
  "HOKKAIDO_TOHOKU",
  "KANTO",
  "CHUBU",
  "KINKI",
  "CHUGOKU_SHIKOKU",
  "KYUSHU_OKINAWA"
] as const;

export const ACTOR_EVENT_VALUES = [
  "COMPANY_DIAG",
  "COMPANY_EXPORT",
  "RISS_REVIEW_DONE",
  "BUYER_COHORT_CHECK"
] as const;

const ALLOWED_CLOUD_SUITES = new Set(["M365_BIZ_STANDARD", "M365_BIZ_PREMIUM", "GOOGLE_WORKSPACE", "OTHER_SAAS"]);
const ALLOWED_ENDPOINT_OS = new Set(["WIN11_DEFENDER", "WIN11_EDR", "MACOS_STANDARD", "MIXED_WIN_MAC"]);
const ALLOWED_BOUNDARY = new Set(["ROUTER_FW_STANDARD", "UTM_MANAGED"]);
const ALLOWED_SERVER_INFRA = new Set(["NO_ONPREM_SERVER", "ONPREM_SERVER", "CLOUD_IAAS"]);
const ALLOWED_IN_HOUSE_DEV = new Set(["NO", "YES"]);
const LINTER_FLAG_RE = /^[A-Z0-9_]{2,40}$/;

export type IndustryV3 = (typeof INDUSTRY_V3_VALUES)[number];
export type EmployeeBandV3 = (typeof EMPLOYEE_BAND_V3_VALUES)[number];
export type SupplyTierV3 = (typeof SUPPLY_TIER_V3_VALUES)[number];
export type RegionBlockV3 = (typeof REGION_BLOCK_V3_VALUES)[number];
export type ActorEventV3 = (typeof ACTOR_EVENT_VALUES)[number];

export interface TelemetryEventV3 {
  schema_version: "telemetry-v3";
  month_bucket: string; // YYYY-MM (server clock)
  actor_event: ActorEventV3;
  industry: IndustryV3;
  employee_band: EmployeeBandV3;
  supply_tier: SupplyTierV3;
  region_block: RegionBlockV3;
  it_stack: {
    cloudSuite: string;
    endpointOs: string;
    networkBoundary: string;
    serverInfra: string;
    hasInHouseDev: string;
  };
  applicable_count: number;
  cleared_count: number;
  initial_gap_ids: string[];
  remaining_gap_ids: string[];
  na_criteria_ids: string[];
  linter_flags: string[];
}

let cachedOfficialRuleIds: ReadonlySet<string> | null = null;

export function getOfficialCriterionIdSet(): ReadonlySet<string> {
  if (cachedOfficialRuleIds) return cachedOfficialRuleIds;
  const candidates = [
    path.resolve(process.cwd(), "data/star3_rules_v1.json"),
    path.resolve(__dirname, "../../../data/star3_rules_v1.json"),
    path.resolve(__dirname, "../../data/star3_rules_v1.json")
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) {
      const parsed = JSON.parse(fs.readFileSync(p, "utf8")) as { rules: Array<{ criterionId: string }> };
      cachedOfficialRuleIds = new Set(parsed.rules.map((r) => r.criterionId));
      return cachedOfficialRuleIds;
    }
  }
  throw new Error("Official star3_rules_v1.json dictionary not found.");
}

function requireEnum<T extends string>(val: unknown, allowed: readonly T[], fieldName: string): T {
  const s = String(val ?? "").trim() as T;
  if (!allowed.includes(s)) {
    throw new DomainHttpError(400, "INVALID_ENUM_VALUE", `統計フィールド ${fieldName} の値が不正です。`);
  }
  return s;
}

function sanitizeCriterionArray(raw: unknown, maxItems: number, fieldName: string): string[] {
  if (!Array.isArray(raw)) {
    throw new DomainHttpError(400, "INVALID_ARRAY_FIELD", `${fieldName} は配列である必要があります。`);
  }
  if (raw.length > maxItems) {
    throw new DomainHttpError(400, "ARRAY_TOO_LONG", `${fieldName} の要素数が上限を超えています。`);
  }
  const official = getOfficialCriterionIdSet();
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    const cid = String(item ?? "").trim();
    if (!official.has(cid)) {
      throw new DomainHttpError(400, "UNKNOWN_CRITERION_ID", `未定義の評価基準IDが含まれています: ${fieldName}`);
    }
    if (!seen.has(cid)) {
      seen.add(cid);
      out.push(cid);
    }
  }
  return out;
}

/**
 * Validates and normalizes incoming anonymous telemetry strictly against ASCII allowlists.
 * Rejects any unexpected field, non-ASCII character, email, corp number, or free text.
 */
export function validateTelemetryInput(rawPayload: unknown, now: Date = new Date()): TelemetryEventV3 {
  if (!rawPayload || typeof rawPayload !== "object" || Array.isArray(rawPayload)) {
    throw new DomainHttpError(400, "INVALID_TELEMETRY_PAYLOAD", "統計ペイロード形式が不正です。");
  }
  const p = rawPayload as Record<string, unknown>;

  const allowedTopKeys = new Set([
    "consentConfirmed",
    "actor_event",
    "industry",
    "employee_band",
    "supply_tier",
    "region_block",
    "it_stack",
    "applicable_count",
    "cleared_count",
    "initial_gap_ids",
    "remaining_gap_ids",
    "na_criteria_ids",
    "linter_flags"
  ]);
  for (const k of Object.keys(p)) {
    if (!allowedTopKeys.has(k)) {
      throw new DomainHttpError(400, "UNEXPECTED_TELEMETRY_KEY", `許可されていないフィールドが含まれています: ${k}`);
    }
  }

  if (p.consentConfirmed !== true) {
    throw new DomainHttpError(400, "CONSENT_REQUIRED", "匿名統計データの送信には明示的な同意が必要です。");
  }

  const actor_event = requireEnum(p.actor_event, ACTOR_EVENT_VALUES, "actor_event");
  const industry = requireEnum(p.industry, INDUSTRY_V3_VALUES, "industry");
  const employee_band = requireEnum(p.employee_band, EMPLOYEE_BAND_V3_VALUES, "employee_band");
  const supply_tier = requireEnum(p.supply_tier, SUPPLY_TIER_V3_VALUES, "supply_tier");
  const region_block = requireEnum(p.region_block, REGION_BLOCK_V3_VALUES, "region_block");

  if (!p.it_stack || typeof p.it_stack !== "object" || Array.isArray(p.it_stack)) {
    throw new DomainHttpError(400, "INVALID_IT_STACK", "it_stack が不正です。");
  }
  const st = p.it_stack as Record<string, unknown>;
  const cloudSuite = String(st.cloudSuite ?? "").trim();
  const endpointOs = String(st.endpointOs ?? "").trim();
  const networkBoundary = String(st.networkBoundary ?? "").trim();
  const serverInfra = String(st.serverInfra ?? "").trim();
  const hasInHouseDev = String(st.hasInHouseDev ?? "").trim();

  if (
    !ALLOWED_CLOUD_SUITES.has(cloudSuite) ||
    !ALLOWED_ENDPOINT_OS.has(endpointOs) ||
    !ALLOWED_BOUNDARY.has(networkBoundary) ||
    !ALLOWED_SERVER_INFRA.has(serverInfra) ||
    !ALLOWED_IN_HOUSE_DEV.has(hasInHouseDev)
  ) {
    throw new DomainHttpError(400, "INVALID_IT_STACK_ENUM", "it_stack の選択肢が不正です。");
  }

  const applicable_count = Number(p.applicable_count);
  const cleared_count = Number(p.cleared_count);
  if (
    !Number.isInteger(applicable_count) ||
    applicable_count < 1 ||
    applicable_count > 81 ||
    !Number.isInteger(cleared_count) ||
    cleared_count < 0 ||
    cleared_count > applicable_count
  ) {
    throw new DomainHttpError(400, "INVALID_CRITERIA_COUNTS", "基準件数の整合性が不正です。");
  }

  const initial_gap_ids = sanitizeCriterionArray(p.initial_gap_ids ?? [], 81, "initial_gap_ids");
  const remaining_gap_ids = sanitizeCriterionArray(p.remaining_gap_ids ?? [], 81, "remaining_gap_ids");
  const na_criteria_ids = sanitizeCriterionArray(p.na_criteria_ids ?? [], 15, "na_criteria_ids");

  const rawFlags = Array.isArray(p.linter_flags) ? p.linter_flags : [];
  if (rawFlags.length > 15) {
    throw new DomainHttpError(400, "ARRAY_TOO_LONG", "linter_flags が多すぎます。");
  }
  const linter_flags: string[] = [];
  for (const f of rawFlags) {
    const flag = String(f ?? "").trim();
    if (!LINTER_FLAG_RE.test(flag)) {
      throw new DomainHttpError(400, "INVALID_LINTER_FLAG", "linter_flags に不正な形式が含まれています。");
    }
    if (!linter_flags.includes(flag)) linter_flags.push(flag);
  }

  const event: TelemetryEventV3 = {
    schema_version: "telemetry-v3",
    month_bucket: now.toISOString().slice(0, 7),
    actor_event,
    industry,
    employee_band,
    supply_tier,
    region_block,
    it_stack: { cloudSuite, endpointOs, networkBoundary, serverInfra, hasInHouseDev },
    applicable_count,
    cleared_count,
    initial_gap_ids,
    remaining_gap_ids,
    na_criteria_ids,
    linter_flags
  };

  // Fail-closed ASCII-only & anti-PII assertion
  const serialized = JSON.stringify(event);
  if (/[^\x20-\x7E]/.test(serialized) || serialized.includes("@")) {
    throw new DomainHttpError(400, "PII_OR_NON_ASCII_BLOCKED", "統計データに非ASCII文字または識別子は含められません。");
  }
  return event;
}

export interface BenchmarkSummary {
  total_samples: number;
  avg_readiness_pct: number;
  top_initial_gap_criteria: Array<{ criterionId: string; count: number; pct: number }>;
  cloud_suite_share: Record<string, number>;
  industry_readiness_k_safe: Record<string, { sampleCount: number; avgReadinessPct: number }>;
}

/**
 * Aggregates anonymous telemetry with k-anonymity threshold (default k >= 5 for aggregate average,
 * and zero single-company drilldown).
 */
export function computeBenchmarks(events: TelemetryEventV3[], minK: number = 5): BenchmarkSummary {
  const n = events.length;
  if (n === 0) {
    return {
      total_samples: 0,
      avg_readiness_pct: 0,
      top_initial_gap_criteria: [],
      cloud_suite_share: {},
      industry_readiness_k_safe: {}
    };
  }

  let pctSum = 0;
  const gapCounts = new Map<string, number>();
  const cloudCounts: Record<string, number> = {};
  const indBuckets = new Map<string, { count: number; pctSum: number }>();

  for (const ev of events) {
    const pct = ev.applicable_count > 0 ? Math.round((ev.cleared_count / ev.applicable_count) * 100) : 0;
    pctSum += pct;

    const gapsToCount = ev.initial_gap_ids.length > 0 ? ev.initial_gap_ids : ev.remaining_gap_ids;
    for (const cid of gapsToCount) {
      gapCounts.set(cid, (gapCounts.get(cid) ?? 0) + 1);
    }

    const cs = ev.it_stack.cloudSuite;
    cloudCounts[cs] = (cloudCounts[cs] ?? 0) + 1;

    const cur = indBuckets.get(ev.industry) ?? { count: 0, pctSum: 0 };
    cur.count += 1;
    cur.pctSum += pct;
    indBuckets.set(ev.industry, cur);
  }

  const top_initial_gap_criteria = Array.from(gapCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 12)
    .map(([criterionId, count]) => ({
      criterionId,
      count,
      pct: Math.round((count / n) * 100)
    }));

  const industry_readiness_k_safe: Record<string, { sampleCount: number; avgReadinessPct: number }> = {};
  for (const [ind, bucket] of indBuckets.entries()) {
    if (bucket.count >= minK) {
      industry_readiness_k_safe[ind] = {
        sampleCount: bucket.count,
        avgReadinessPct: Math.round(bucket.pctSum / bucket.count)
      };
    }
  }

  return {
    total_samples: n,
    avg_readiness_pct: Math.round(pctSum / n),
    top_initial_gap_criteria,
    cloud_suite_share: cloudCounts,
    industry_readiness_k_safe
  };
}

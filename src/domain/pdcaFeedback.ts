import { DomainHttpError } from "./errors";
import { getOfficialCriterionIdSet } from "./telemetryV3";

export const PDCA_TARGET_TYPES = [
  "CRITERION",
  "CLUSTER_GUIDE",
  "ZOOM_CHECKLIST",
  "LINTER_RULE",
  "WORKBENCH_UI"
] as const;

export const PDCA_SIGNAL_CODES = [
  "COMMON_FAKE_POINT",
  "CRITERION_AMBIGUOUS",
  "GUIDE_NEEDS_UPDATE",
  "UI_FRICTION",
  "TIME_SAVED_GOOD"
] as const;

export const PDCA_ACTOR_ROLES = [
  "RISS",
  "COMPANY_IT",
  "BUYER_AUDITOR"
] as const;

export const PDCA_DURATION_BANDS = [
  "UNDER_15M",
  "15_30M",
  "30_60M",
  "OVER_60M",
  "NA"
] as const;

export type PdcaTargetType = (typeof PDCA_TARGET_TYPES)[number];
export type PdcaSignalCode = (typeof PDCA_SIGNAL_CODES)[number];
export type PdcaActorRole = (typeof PDCA_ACTOR_ROLES)[number];
export type PdcaDurationBand = (typeof PDCA_DURATION_BANDS)[number];

export interface PdcaSignalV3 {
  schema_version: "pdca-v3";
  month_bucket: string;
  target_type: PdcaTargetType;
  target_id: string;
  signal_code: PdcaSignalCode;
  actor_role: PdcaActorRole;
  review_duration_band: PdcaDurationBand;
  scrubbed_note: string;
}

const ZERO_WIDTH_RE = /[\u200B-\u200D\uFEFF]/g;
const EMAIL_RE = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
const URL_RE = /https?:\/\/[^\s]+/gi;
const PHONE_RE = /(?:\+?81[-\s]?)?0\d{1,4}[-\s]?\d{1,4}[-\s]?\d{3,4}/g;
const CORP_NUM_RE = /(?<!\d)[1-9](?:[-\s]?\d){12}(?!\d)/g;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
const LEGAL_CORP_RE =
  /(?:(?:株式会社|有限会社|合同会社|一般社団法人|医療法人|\(株\)|（株）|㈱)[^\s、。，．「」『』()（）]{1,24}|[^\s、。，．「」『』()（）]{1,24}(?:株式会社|有限会社|合同会社|\(株\)|（株）|㈱))/g;

/**
 * Scrubs emails, URLs, phones, 13-digit corporate numbers, IP addresses, and company names
 * from optional RISS PDCA improvement notes.
 */
export function scrubPdcaNote(rawNote: unknown): string {
  const normalized = String(rawNote ?? "")
    .normalize("NFKC")
    .replace(ZERO_WIDTH_RE, "")
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, " ")
    .trim()
    .slice(0, 280);
  if (!normalized) return "";
  return normalized
    .replace(EMAIL_RE, "[メール除去]")
    .replace(URL_RE, "[URL除去]")
    .replace(CORP_NUM_RE, "[法人番号除去]")
    .replace(PHONE_RE, "[電話除去]")
    .replace(IPV4_RE, "[IP除去]")
    .replace(LEGAL_CORP_RE, "[法人名除去]");
}

function validateTargetId(targetType: PdcaTargetType, rawId: unknown): string {
  const id = String(rawId ?? "").trim();
  if (targetType === "CRITERION") {
    if (!getOfficialCriterionIdSet().has(id)) {
      throw new DomainHttpError(400, "INVALID_CRITERION_TARGET", "対象の評価基準IDが不正です。");
    }
    return id;
  }
  if (targetType === "CLUSTER_GUIDE") {
    if (!/^CL-(0[1-9]|1[0-4])$/.test(id)) {
      throw new DomainHttpError(400, "INVALID_CLUSTER_TARGET", "対象の対策クラスタIDが不正です。");
    }
    return id;
  }
  if (!/^[A-Z0-9_-]{2,32}$/.test(id)) {
    throw new DomainHttpError(400, "INVALID_TARGET_ID", "対象IDは英大文字・数字・ハイフンで指定してください。");
  }
  return id;
}

export function validatePdcaInput(rawPayload: unknown, now: Date = new Date()): PdcaSignalV3 {
  if (!rawPayload || typeof rawPayload !== "object" || Array.isArray(rawPayload)) {
    throw new DomainHttpError(400, "INVALID_PDCA_PAYLOAD", "PDCAフィードバックの形式が不正です。");
  }
  const p = rawPayload as Record<string, unknown>;
  if (p.consentConfirmed !== true) {
    throw new DomainHttpError(400, "CONSENT_REQUIRED", "フィードバック送信には匿名データ利用への同意が必要です。");
  }

  const target_type = String(p.target_type ?? "").trim() as PdcaTargetType;
  if (!(PDCA_TARGET_TYPES as readonly string[]).includes(target_type)) {
    throw new DomainHttpError(400, "INVALID_TARGET_TYPE", "target_type が不正です。");
  }
  const target_id = validateTargetId(target_type, p.target_id);

  const signal_code = String(p.signal_code ?? "").trim() as PdcaSignalCode;
  if (!(PDCA_SIGNAL_CODES as readonly string[]).includes(signal_code)) {
    throw new DomainHttpError(400, "INVALID_SIGNAL_CODE", "signal_code が不正です。");
  }

  const actor_role = String(p.actor_role ?? "").trim() as PdcaActorRole;
  if (!(PDCA_ACTOR_ROLES as readonly string[]).includes(actor_role)) {
    throw new DomainHttpError(400, "INVALID_ACTOR_ROLE", "actor_role が不正です。");
  }

  const review_duration_band = String(p.review_duration_band ?? "NA").trim() as PdcaDurationBand;
  if (!(PDCA_DURATION_BANDS as readonly string[]).includes(review_duration_band)) {
    throw new DomainHttpError(400, "INVALID_DURATION_BAND", "review_duration_band が不正です。");
  }

  return {
    schema_version: "pdca-v3",
    month_bucket: now.toISOString().slice(0, 7),
    target_type,
    target_id,
    signal_code,
    actor_role,
    review_duration_band,
    scrubbed_note: scrubPdcaNote(p.note)
  };
}

export interface PdcaBacklogItem {
  target_type: PdcaTargetType;
  target_id: string;
  total_signals: number;
  riss_signals: number;
  by_signal: Record<string, number>;
}

export interface PublicPdcaBacklog {
  total_signals: number;
  duration_distribution: Record<string, number>;
  priority_items: PdcaBacklogItem[];
}

/**
 * Aggregates PDCA signals into a public priority backlog.
 * NEVER exposes `scrubbed_note` free text on any public GET endpoint.
 */
export function aggregatePdcaBacklog(signals: PdcaSignalV3[]): PublicPdcaBacklog {
  const durationDist: Record<string, number> = {};
  const map = new Map<string, PdcaBacklogItem>();

  for (const s of signals) {
    if (s.review_duration_band !== "NA") {
      durationDist[s.review_duration_band] = (durationDist[s.review_duration_band] ?? 0) + 1;
    }
    const key = `${s.target_type}:${s.target_id}`;
    const item = map.get(key) ?? {
      target_type: s.target_type,
      target_id: s.target_id,
      total_signals: 0,
      riss_signals: 0,
      by_signal: {}
    };
    item.total_signals += 1;
    if (s.actor_role === "RISS") item.riss_signals += 1;
    item.by_signal[s.signal_code] = (item.by_signal[s.signal_code] ?? 0) + 1;
    map.set(key, item);
  }

  // Weight RISS friction/fake-point signals higher for PDCA prioritization
  const priority_items = Array.from(map.values())
    .sort((a, b) => b.riss_signals * 2 + b.total_signals - (a.riss_signals * 2 + a.total_signals))
    .slice(0, 25);

  return {
    total_signals: signals.length,
    duration_distribution: durationDist,
    priority_items
  };
}

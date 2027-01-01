import { extractEmailDomain } from "./corpAndEmail";
import { DomainHttpError, HandoffCompany, HandoffEnv, HandoffPayload } from "./handoffValidator";
import { buildScrubbedScopeSvg } from "./scopeSvg";

const ZERO_WIDTH_RE = /[\u200B-\u200D\uFEFF]/g;
const LEGAL_ENTITY_RE = /(株式会社|有限会社|合同会社|合資会社|合名会社|一般社団法人|一般財団法人|公益社団法人|公益財団法人|医療法人|学校法人|特定非営利活動法人|\(株\)|（株）|㈱|\(有\)|（有）|㈲|\(同\)|（同）)/g;

const EMAIL_RE = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
// JP landline/mobile with or without hyphens
const PHONE_RE = /(?:\+?81[-\s]?)?0\d{1,4}[-\s]?\d{1,4}[-\s]?\d{3,4}/g;
const CORP_NUM_RE = /(?<!\d)[1-9](?:[-\s]?\d){12}(?!\d)/g;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
const IPV6_RE = /\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/g;

function normalizeForScan(s: string): string {
  return s.normalize("NFKC").replace(ZERO_WIDTH_RE, "");
}

function compactForResidualCheck(s: string): string {
  return normalizeForScan(s).replace(/[\s\u3000\-‐‑‒–—―]+/g, "").toLowerCase();
}

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split(".").map((x) => Number.parseInt(x, 10));
  if (parts.length !== 4) return false;
  if (parts[0] === 10) return true;
  if (parts[0] === 127) return true;
  if (parts[0] === 192 && parts[1] === 168) return true;
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  return false;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function buildFlexiblePattern(term: string): RegExp | null {
  const clean = normalizeForScan(term).replace(/\s+/g, "");
  if (clean.length < 2) return null;
  const chars = Array.from(clean).map(escapeRegExp);
  // Matches obfuscation via spaces/zero-width chars inserted between characters.
  return new RegExp(chars.join("[\\s\\u3000\\u200B-\\u200D\\uFEFF]*"), "gi");
}

export interface DictionaryToken {
  raw: string;
  replacement: string;
  minLength: number;
}

function extractDictionaryTokens(company: HandoffCompany, verifiedEmail: string): DictionaryToken[] {
  const tokens: DictionaryToken[] = [];
  const push = (val: unknown, replacement: string, minLength = 2) => {
    const s = String(val ?? "").trim();
    if (s.length >= minLength) {
      tokens.push({ raw: s, replacement, minLength });
    }
  };

  const orgName = String(company.org_name ?? "").trim();
  push(orgName, "[申請組織]", 2);
  const coreOrg = normalizeForScan(orgName).replace(LEGAL_ENTITY_RE, "").replace(/[\s\u3000]+/g, "").trim();
  if (coreOrg.length >= 2) {
    tokens.push({ raw: coreOrg, replacement: "[申請組織]", minLength: 2 });
  }

  push(company.corporate_number, "[法人番号]", 10);
  push(String(company.corporate_number ?? "").replace(/[-\s]/g, ""), "[法人番号]", 10);
  push(company.hq_location, "[所在地]", 3);
  push(company.representative_name, "[担当者]", 2);
  push(company.security_executive_name, "[担当者]", 2);
  push(company.security_lead_name, "[担当者]", 2);
  push(company.partner_1_name, "[取引先]", 2);
  push(company.it_vendor_name, "[保守事業者]", 2);
  push(company.router_maintainer, "[保守事業者]", 2);
  push(company.dept_email, "[メールアドレス]", 5);
  push(company.exec_email, "[メールアドレス]", 5);
  push(company.it_vendor_contact, "[メールアドレス]", 5);
  push(verifiedEmail, "[メールアドレス]", 5);

  const deptDomain = extractEmailDomain(company.dept_email);
  if (deptDomain) tokens.push({ raw: deptDomain, replacement: "[独自ドメイン]", minLength: 4 });
  const verifiedDomain = extractEmailDomain(verifiedEmail);
  if (verifiedDomain) tokens.push({ raw: verifiedDomain, replacement: "[独自ドメイン]", minLength: 4 });

  // Replace longest terms first to avoid partial remnants.
  return tokens.sort((a, b) => b.raw.length - a.raw.length);
}

function applyPass1AndPass2(input: string, dict: DictionaryToken[]): string {
  let text = input;
  // Pass 1: exact dictionary substitution
  for (const t of dict) {
    const re = new RegExp(escapeRegExp(t.raw), "gi");
    text = text.replace(re, t.replacement);
  }
  // Pass 2: regex pattern masking
  text = text.replace(EMAIL_RE, "[メールアドレス]");
  text = text.replace(CORP_NUM_RE, "[法人番号]");
  text = text.replace(PHONE_RE, "[電話番号]");
  text = text.replace(IPV6_RE, "[IPアドレス]");
  text = text.replace(IPV4_RE, (ip) => (isPrivateIpv4(ip) ? ip : "[IPアドレス]"));
  return text;
}

export function scrubText6Pass(
  rawText: string,
  dict: DictionaryToken[],
  options: { skipResidualAssertion?: boolean; forbiddenTerms?: string[] } = {}
): string {
  // Pass 1 & Pass 2 on raw text
  let out = applyPass1AndPass2(String(rawText ?? ""), dict);

  // Pass 3: Unicode NFKC normalization + zero-width strip + flexible spaced-obfuscation rescan
  out = normalizeForScan(out);
  for (const t of dict) {
    const flexRe = buildFlexiblePattern(t.raw);
    if (flexRe) out = out.replace(flexRe, t.replacement);
  }
  out = applyPass1AndPass2(out, dict);

  // Pass 6: Fail-closed residual check assertion
  if (!options.skipResidualAssertion) {
    assertNoResidualIdentity(out, options.forbiddenTerms ?? []);
  }
  return out;
}

export function assertNoResidualIdentity(scrubbedSerialized: string, forbiddenTerms: string[]): void {
  const compact = compactForResidualCheck(scrubbedSerialized);
  for (const rawTerm of forbiddenTerms) {
    const term = compactForResidualCheck(rawTerm);
    if (term.length < 3) continue;
    if (compact.includes(term)) {
      throw new DomainHttpError(
        422,
        "SCRUB_RESIDUAL_DETECTED",
        "匿名化処理後のデータに識別情報の残留が検知されたため保存を中断しました。自由記述欄の社名・法人番号・メールアドレス等を削除して再度お試しください。"
      );
    }
  }
}

import { CoarseOrgProfile, normalizeCoarseProfile } from "./telemetryExtractor";

export interface ScrubbedAssessmentPayload {
  env: Record<string, unknown>;
  coarseProfile: CoarseOrgProfile;
  clusterAnswers: Record<string, string>;
  criterionDone: Record<string, boolean>;
  customAnswersScrubbed: Record<string, string>;
  drillChecks: Record<string, boolean>;
  lastInspectionDate: string;
  scopeDiagramSvgScrubbed: string;
}

export interface ScrubOptions {
  /** Test-only hook to simulate a residual leak reaching Pass 6 fail-closed assertion. */
  injectResidualForTest?: string;
}

export function scrubPayloadForBlindVault(
  payload: HandoffPayload,
  verifiedEmail: string,
  options: ScrubOptions = {}
): ScrubbedAssessmentPayload {
  const company = payload.company;
  const dict = extractDictionaryTokens(company, verifiedEmail);

  const coreOrg = normalizeForScan(String(company.org_name ?? ""))
    .replace(LEGAL_ENTITY_RE, "")
    .replace(/[\s\u3000]+/g, "")
    .trim();
  const corpDigits = String(company.corporate_number ?? "").replace(/[-\s]/g, "");
  const deptDomain = extractEmailDomain(company.dept_email) ?? "";
  const verifiedDomain = extractEmailDomain(verifiedEmail) ?? "";

  const forbiddenTerms = [
    corpDigits,
    String(company.dept_email ?? "").trim(),
    verifiedEmail.trim(),
    deptDomain,
    verifiedDomain,
    coreOrg.length >= 3 ? coreOrg : ""
  ].filter((t) => t.length >= 3);

  const scrubbedCustom: Record<string, string> = {};
  const rawCustom = payload.customAnswers && typeof payload.customAnswers === "object" ? payload.customAnswers : {};
  for (const [cid, val] of Object.entries(rawCustom)) {
    if (typeof val !== "string") continue;
    const clipped = val.slice(0, 2000);
    scrubbedCustom[cid] = scrubText6Pass(clipped, dict, { skipResidualAssertion: true });
  }
  if (options.injectResidualForTest) {
    scrubbedCustom["_test_residual"] = options.injectResidualForTest;
  }

  // Strictly whitelist env (no arbitrary keys carrying PII).
  const srcEnv: HandoffEnv = payload.env && typeof payload.env === "object" ? payload.env : {};
  const safeEnv: Record<string, unknown> = {
    cloudSuite: String(srcEnv.cloudSuite ?? "").slice(0, 40),
    endpointOs: String(srcEnv.endpointOs ?? "").slice(0, 40),
    serverInfra: String(srcEnv.serverInfra ?? "").slice(0, 40),
    networkBoundary: String(srcEnv.networkBoundary ?? "").slice(0, 40),
    hasInHouseDev: String(srcEnv.hasInHouseDev ?? "").slice(0, 16),
    scopeFlags: {
      sharesConfidentialWithPartners: Boolean(srcEnv.scopeFlags?.sharesConfidentialWithPartners),
      storesHighConfidentialInCloud: Boolean(srcEnv.scopeFlags?.storesHighConfidentialInCloud),
      hasBcpCriticalSystem: Boolean(srcEnv.scopeFlags?.hasBcpCriticalSystem),
      hasDispatchOrSeconded: Boolean(srcEnv.scopeFlags?.hasDispatchOrSeconded),
      hasGuestWifi: Boolean(srcEnv.scopeFlags?.hasGuestWifi)
    }
  };

  // Whitelist clusterAnswers, criterionDone, drillChecks
  const safeClusters: Record<string, string> = {};
  for (const [k, v] of Object.entries(payload.clusterAnswers || {})) {
    if (/^CL-\d{2}$/.test(k) && (v === "DONE" || v === "PARTIAL" || v === "NO")) {
      safeClusters[k] = v;
    }
  }

  const safeCriterionDone: Record<string, boolean> = {};
  for (const [k, v] of Object.entries(payload.criterionDone || {})) {
    if (/^\d-\d-\d-\d$/.test(k)) {
      safeCriterionDone[k] = Boolean(v);
    }
  }

  const safeDrills: Record<string, boolean> = {};
  for (const [k, v] of Object.entries(payload.drillChecks || {})) {
    if (/^[a-zA-Z0-9_-]{1,40}$/.test(k)) {
      safeDrills[k] = Boolean(v);
    }
  }

  // Server-generated XML-escaped SVG diagram (never trusts client SVG).
  const scopeDiagramSvgScrubbed = buildScrubbedScopeSvg({
    cloudSuite: String(safeEnv.cloudSuite),
    endpointOs: String(safeEnv.endpointOs),
    networkBoundary: String(safeEnv.networkBoundary),
    serverInfra: String(safeEnv.serverInfra),
    hasGuestWifi: Boolean((safeEnv.scopeFlags as Record<string, boolean>).hasGuestWifi)
  });

  const result: ScrubbedAssessmentPayload = {
    env: safeEnv,
    coarseProfile: normalizeCoarseProfile(company as Record<string, unknown>),
    clusterAnswers: safeClusters,
    criterionDone: safeCriterionDone,
    customAnswersScrubbed: scrubbedCustom,
    drillChecks: safeDrills,
    lastInspectionDate: String(company.last_inspection_date ?? "").slice(0, 32),
    scopeDiagramSvgScrubbed
  };

  // Pass 6: Fail-closed assertion across the ENTIRE serialized Vault B payload
  assertNoResidualIdentity(JSON.stringify(result), forbiddenTerms);

  return result;
}

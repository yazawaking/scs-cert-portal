import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { isCorporateDomainEmail, isValidCorporateNumber } from "./corpAndEmail";

export const HANDOFF_SCHEMA_VERSION = "scs-handoff/v1";
export const HANDOFF_MAX_BYTES = 512 * 1024;
export const RULE_DICTIONARY_VERSION = "SCS-400_v1.1_SCS-410_v1.0.1";

const PLACEHOLDER_ORG_NAMES = new Set([
  "〇〇株式会社",
  "株式会社サンプル製作所",
  "サンプル株式会社",
  "テスト株式会社",
  "株式会社テスト"
]);

export interface HandoffEnv {
  cloudSuite?: string;
  endpointOs?: string;
  serverInfra?: string;
  networkBoundary?: string;
  hasInHouseDev?: string;
  scopeFlags?: Record<string, boolean>;
  [key: string]: unknown;
}

export interface HandoffCompany {
  org_name: string;
  corporate_number: string;
  representative_title: string;
  representative_name: string;
  hq_location: string;
  scope_unit_label: string;
  security_executive_title: string;
  security_executive_name: string;
  security_dept_name: string;
  security_lead_name: string;
  dept_email: string;
  exec_email?: string;
  exec_phone?: string;
  dept_phone?: string;
  it_vendor_name?: string;
  it_vendor_phone?: string;
  it_vendor_contact?: string;
  bcp_business_system?: string;
  router_maker?: string;
  router_model?: string;
  router_maintainer?: string;
  partner_1_name?: string;
  last_inspection_date: string;
  pc_count_1?: string;
  [key: string]: unknown;
}

export interface HandoffPayload {
  env: HandoffEnv;
  clusterAnswers: Record<string, string>;
  criterionDone: Record<string, boolean>;
  customAnswers: Record<string, string>;
  company: HandoffCompany;
  drillChecks: Record<string, boolean>;
}

export interface HandoffPackage {
  schemaVersion: string;
  packageType: string;
  readyForCertification: boolean;
  exportedAt?: string;
  ruleDictionaryVersion?: string;
  payload: HandoffPayload;
  payloadSha256: string;
}

export class DomainHttpError extends Error {
  public readonly statusCode: number;
  public readonly code: string;
  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

interface RuleDictionary {
  totalCriteria: number;
  rules: Array<{ criterionId: string; categoryNo: string; requirementNo: string; criterionText: string }>;
}

let cachedRuleIds: string[] | null = null;
let cachedRuleDict: RuleDictionary | null = null;

export function loadRuleDictionary(): RuleDictionary {
  if (cachedRuleDict) return cachedRuleDict;
  const candidates = [
    path.resolve(process.cwd(), "data/star3_rules_v1.json"),
    path.resolve(__dirname, "../../../data/star3_rules_v1.json"),
    path.resolve(__dirname, "../../data/star3_rules_v1.json")
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) {
      cachedRuleDict = JSON.parse(fs.readFileSync(p, "utf8")) as RuleDictionary;
      cachedRuleIds = cachedRuleDict.rules.map((r) => r.criterionId);
      return cachedRuleDict;
    }
  }
  throw new Error("Official rule dictionary star3_rules_v1.json not found.");
}

export function getOfficialRuleIds(): string[] {
  if (cachedRuleIds) return cachedRuleIds;
  loadRuleDictionary();
  return cachedRuleIds || [];
}

export function parseJsonRejectingPollution(rawText: string): unknown {
  if (typeof rawText !== "string") {
    throw new DomainHttpError(400, "INVALID_JSON", "JSON形式が不正です。");
  }
  if (Buffer.byteLength(rawText, "utf8") > HANDOFF_MAX_BYTES) {
    throw new DomainHttpError(400, "HANDOFF_TOO_LARGE", "引き継ぎファイルサイズが上限（512KB）を超えています。");
  }
  try {
    return JSON.parse(rawText, (key, value) => {
      if (key === "__proto__" || key === "constructor" || key === "prototype") {
        throw new DomainHttpError(400, "PROTOTYPE_POLLUTION_BLOCKED", "不正なプロパティ名が含まれています。");
      }
      return value;
    });
  } catch (err) {
    if (err instanceof DomainHttpError) throw err;
    throw new DomainHttpError(400, "INVALID_JSON", "JSONの解析に失敗しました。");
  }
}

export function assertNoDangerousKeys(obj: unknown): void {
  const seen = new Set<unknown>();
  const stack: unknown[] = [obj];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (cur === null || typeof cur !== "object") continue;
    if (seen.has(cur)) continue;
    seen.add(cur);
    if (Array.isArray(cur)) {
      for (const item of cur) stack.push(item);
      continue;
    }
    const rec = cur as Record<string, unknown>;
    for (const key of Object.getOwnPropertyNames(rec)) {
      if (key === "__proto__" || key === "constructor" || key === "prototype") {
        throw new DomainHttpError(400, "PROTOTYPE_POLLUTION_BLOCKED", "不正なプロパティ名が含まれています。");
      }
      stack.push(rec[key]);
    }
  }
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

export function isCriterionNaForEnv(env: HandoffEnv, cid: string): boolean {
  const flags = isPlainObject(env.scopeFlags) ? env.scopeFlags : {};
  if (cid === "3-1-1-2" && env.serverInfra === "NO_ONPREM_SERVER") return true;
  if (cid === "4-1-2-4" && env.hasInHouseDev === "NO") return true;
  if ((cid === "2-1-2-1" || cid === "2-1-4-1") && !flags.sharesConfidentialWithPartners) return true;
  if (cid === "4-1-3-2" && !flags.storesHighConfidentialInCloud) return true;
  if (cid === "7-1-1-1" && !flags.hasBcpCriticalSystem) return true;
  return false;
}

export function isInspectionWithin365Days(dateStr: unknown, nowDate: Date = new Date()): boolean {
  const s = String(dateStr ?? "").trim();
  const m = s.match(/^(\d{4})(?:年|[-/])(\d{1,2})(?:月|[-/])(\d{1,2})日?$/);
  if (!m) return false;
  const y = Number.parseInt(m[1], 10);
  const mo = Number.parseInt(m[2], 10);
  const d = Number.parseInt(m[3], 10);
  const dt = new Date(Date.UTC(y, mo - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== mo - 1 || dt.getUTCDate() !== d) return false;
  const todayUtc = Date.UTC(nowDate.getUTCFullYear(), nowDate.getUTCMonth(), nowDate.getUTCDate());
  const ageDays = (todayUtc - dt.getTime()) / 86400000;
  return ageDays >= -1 && ageDays <= 365;
}

export function computePayloadSha256(payload: unknown): string {
  const utf8 = Buffer.from(JSON.stringify(payload), "utf8");
  return crypto.createHash("sha256").update(utf8).digest("hex");
}

export function timingSafeHexEquals(a: string, b: string): boolean {
  if (!/^[0-9a-f]{64}$/.test(a) || !/^[0-9a-f]{64}$/.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

export interface ValidatedHandoffResult {
  pkg: HandoffPackage;
  applicableCount: number;
  clearedCount: number;
  naCount: number;
  naCriteriaIds: string[];
  missingCriteria: string[];
  ruleDictionaryVersion: string;
}

export function validateHandoffPackage(
  rawInput: string | unknown,
  nowDate: Date = new Date()
): ValidatedHandoffResult {
  const doc = typeof rawInput === "string" ? parseJsonRejectingPollution(rawInput) : rawInput;
  assertNoDangerousKeys(doc);

  if (!isPlainObject(doc)) {
    throw new DomainHttpError(400, "INVALID_HANDOFF_ROOT", "引き継ぎファイルの形式が不正です。");
  }
  const serializedSize = Buffer.byteLength(JSON.stringify(doc), "utf8");
  if (serializedSize > HANDOFF_MAX_BYTES) {
    throw new DomainHttpError(400, "HANDOFF_TOO_LARGE", "引き継ぎファイルサイズが上限（512KB）を超えています。");
  }
  if (doc.schemaVersion !== HANDOFF_SCHEMA_VERSION) {
    throw new DomainHttpError(400, "UNSUPPORTED_SCHEMA", "非対応のスキーマです（scs-handoff/v1 のみ受付）。");
  }
  if (doc.packageType !== "CERTIFICATION_HANDOFF") {
    throw new DomainHttpError(400, "NOT_CERTIFICATION_PACKAGE", "専門家確認用の確定引き継ぎファイル（.scs-handoff.json）が必要です。");
  }
  if (doc.readyForCertification !== true) {
    throw new DomainHttpError(400, "HANDOFF_NOT_READY", "全項目クリア済の引き継ぎファイルのみ受付可能です。");
  }
  if (!isPlainObject(doc.payload)) {
    throw new DomainHttpError(400, "INVALID_PAYLOAD", "payload が欠損または不正です。");
  }
  if (typeof doc.payloadSha256 !== "string" || !/^[0-9a-f]{64}$/.test(doc.payloadSha256)) {
    throw new DomainHttpError(400, "INVALID_HASH_FORMAT", "整合性ハッシュ（payloadSha256）の形式が不正です。");
  }

  const recomputed = computePayloadSha256(doc.payload);
  if (!timingSafeHexEquals(recomputed, doc.payloadSha256)) {
    throw new DomainHttpError(400, "HANDOFF_HASH_MISMATCH", "引き継ぎファイルが改ざんまたは破損しています（SHA-256不一致）。");
  }

  const payload = doc.payload as unknown as HandoffPayload;
  if (!isPlainObject(payload.env) || !isPlainObject(payload.criterionDone) || !isPlainObject(payload.company)) {
    throw new DomainHttpError(400, "INVALID_PAYLOAD_FIELDS", "payload の必須フィールドが欠損しています。");
  }

  // Recompute all 81 official criteria on the server.
  const allRuleIds = getOfficialRuleIds();
  let applicableCount = 0;
  let clearedCount = 0;
  let naCount = 0;
  const naCriteriaIds: string[] = [];
  const missingCriteria: string[] = [];

  for (const cid of allRuleIds) {
    if (isCriterionNaForEnv(payload.env, cid)) {
      naCount += 1;
      naCriteriaIds.push(cid);
      continue;
    }
    applicableCount += 1;
    if (payload.criterionDone[cid] === true) {
      clearedCount += 1;
    } else {
      missingCriteria.push(cid);
    }
  }

  if (missingCriteria.length > 0) {
    throw new DomainHttpError(
      400,
      "CRITERIA_INCOMPLETE",
      `未完了の★3評価基準が ${missingCriteria.length} 件あります。SCS評価ドットコム上で全基準を完了してください。`
    );
  }

  const orgName = String(payload.company.org_name ?? "").trim();
  if (!orgName || orgName.length > 200 || PLACEHOLDER_ORG_NAMES.has(orgName)) {
    throw new DomainHttpError(
      400,
      "INVALID_ORG_NAME",
      "会社名が空欄またはサンプル／プレースホルダのままです。正式な法人名を入力して出力し直してください。"
    );
  }

  if (!isValidCorporateNumber(payload.company.corporate_number)) {
    throw new DomainHttpError(400, "INVALID_CORPORATE_NUMBER", "13桁の法人番号（検査数字適合）が不正です。");
  }

  if (!isCorporateDomainEmail(payload.company.dept_email)) {
    throw new DomainHttpError(400, "INVALID_CORPORATE_EMAIL", "フリーメールは不可です。法人独自ドメインのメールアドレスが必要です。");
  }

  if (!isInspectionWithin365Days(payload.company.last_inspection_date, nowDate)) {
    throw new DomainHttpError(400, "INSPECTION_EXPIRED", "点検・確認実施日は直近365日以内の日付が必要です。");
  }

  return {
    pkg: doc as unknown as HandoffPackage,
    applicableCount,
    clearedCount,
    naCount,
    naCriteriaIds,
    missingCriteria,
    ruleDictionaryVersion: RULE_DICTIONARY_VERSION
  };
}

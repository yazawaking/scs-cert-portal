import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { loadRuleDictionary } from "./handoffValidator";
import { HybridSignedManifest, HybridSigningKeyPair, signCanonicalManifest } from "./hybridPqcSigner";

interface ScopeQuestionEntry {
  qNo: string;
  excelRow: number;
  question: string;
  consistencyRule?: string;
  autoMapping?: Record<string, string>;
  template?: string;
}

interface FullRuleEntry {
  criterionId: string;
  categoryNo: string;
  categoryName: string;
  subCategoryNo: string;
  subCategoryName: string;
  requirementNo: string;
  requirementName: string;
  requirementText: string;
  nistFunction: string;
  criterionText: string;
  officialChecks: Array<{
    row: number;
    conformity_N: string;
    method_O?: string;
    question_Q?: string;
  }>;
  answerTemplates_ColR?: Record<string, string | string[]>;
}

let cachedScopeQuestions: ScopeQuestionEntry[] | null = null;

function loadScopeQuestions(): ScopeQuestionEntry[] {
  if (cachedScopeQuestions) return cachedScopeQuestions;
  const candidates = [
    path.resolve(process.cwd(), "data/scope_questions_v1.json"),
    path.resolve(__dirname, "../../../data/scope_questions_v1.json"),
    path.resolve(__dirname, "../../data/scope_questions_v1.json")
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) {
      cachedScopeQuestions = JSON.parse(fs.readFileSync(p, "utf8")) as ScopeQuestionEntry[];
      return cachedScopeQuestions;
    }
  }
  return [];
}

const CRC_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    tbl[n] = c >>> 0;
  }
  return tbl;
})();

function crc32(bytes: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildStoreZipBuffer(files: Array<{ name: string; content: string | Buffer }>): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const file of files) {
    const nameBytes = Buffer.from(file.name, "utf8");
    const dataBytes = typeof file.content === "string" ? Buffer.from(file.content, "utf8") : file.content;
    const crc = crc32(dataBytes);
    const size = dataBytes.length;

    const lh = Buffer.alloc(30 + nameBytes.length);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0x0800, 6);
    lh.writeUInt16LE(0, 8);
    lh.writeUInt16LE(0, 10);
    lh.writeUInt16LE(0x599f, 12);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(size, 18);
    lh.writeUInt32LE(size, 22);
    lh.writeUInt16LE(nameBytes.length, 26);
    lh.writeUInt16LE(0, 28);
    nameBytes.copy(lh, 30);

    localParts.push(lh, dataBytes);

    const ch = Buffer.alloc(46 + nameBytes.length);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0x0800, 8);
    ch.writeUInt16LE(0, 10);
    ch.writeUInt16LE(0, 12);
    ch.writeUInt16LE(0x599f, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(size, 20);
    ch.writeUInt32LE(size, 24);
    ch.writeUInt16LE(nameBytes.length, 28);
    ch.writeUInt16LE(0, 30);
    ch.writeUInt16LE(0, 32);
    ch.writeUInt16LE(0, 34);
    ch.writeUInt16LE(0, 36);
    ch.writeUInt32LE(0, 38);
    ch.writeUInt32LE(offset, 42);
    nameBytes.copy(ch, 46);

    centralParts.push(ch);
    offset += lh.length + size;
  }

  const cdSize = centralParts.reduce((acc, arr) => acc + arr.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, ...centralParts, eocd]);
}

function xmlEscape(s: unknown): string {
  return String(s ?? "")
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function sanitizeSpreadsheetCell(val: unknown): string {
  const s = String(val ?? "");
  if (/^[\s]*[=+\-@\t\r＝＋－＠]/.test(s)) {
    return "'" + s;
  }
  return s;
}

function xlsxInlineCell(col: string, row: number, text: unknown, styleIdx: number): string {
  const val = sanitizeSpreadsheetCell(text);
  return `<c r="${col}${row}" s="${styleIdx}" t="inlineStr"><is><t xml:space="preserve">${xmlEscape(val)}</t></is></c>`;
}

function isNaForEnv(env: Record<string, unknown>, cid: string): boolean {
  const flags = (env.scopeFlags && typeof env.scopeFlags === "object" ? env.scopeFlags : {}) as Record<string, unknown>;
  if (cid === "3-1-1-2" && env.serverInfra === "NO_ONPREM_SERVER") return true;
  if (cid === "4-1-2-4" && env.hasInHouseDev === "NO") return true;
  if ((cid === "2-1-2-1" || cid === "2-1-4-1") && !flags.sharesConfidentialWithPartners) return true;
  if (cid === "4-1-3-2" && !flags.storesHighConfidentialInCloud) return true;
  if (cid === "7-1-1-1" && !flags.hasBcpCriticalSystem) return true;
  return false;
}

export interface FinalAttestationManifest extends Record<string, unknown> {
  blindCaseId: string;
  confirmedDate: string;
  ruleDictionaryVersion: string;
  reviewerName: string;
  reviewerExpertId: string;
  sheetsSha256: string;
  reviewerApprovalSha256: string;
}

export interface SignedXlsxBuildResult {
  xlsxBuffer: Buffer;
  filename: string;
  attestation: HybridSignedManifest<FinalAttestationManifest>;
}

/**
 * Generates an official-format 3-sheet SCS-410AP v1.0.1 .xlsx strictly in RAM
 * and signs the canonical attestation manifest with Hybrid Ed25519 + ML-DSA-65.
 */
export function buildSignedOfficialXlsxInRam(params: {
  blindCaseId: string;
  ruleDictionaryVersion: string;
  env: Record<string, unknown>;
  criterionDone: Record<string, boolean>;
  decryptedIdentity: Record<string, string>;
  decryptedCustomAnswers?: Record<string, string>;
  reviewerName: string;
  reviewerExpertId: string;
  confirmedDate: string;
  reviewerApprovalSha256: string;
  signingKeys: HybridSigningKeyPair;
}): SignedXlsxBuildResult {
  const id = params.decryptedIdentity;
  const orgName = String(id.org_name ?? "");
  const corpNum = String(id.corporate_number ?? "");
  const hqLocation = String(id.hq_location ?? "");
  const repTitle = String(id.representative_title ?? "代表取締役");
  const repName = String(id.representative_name ?? "");
  const scopeUnit = String(id.scope_unit_label ?? "a. 法人全体");
  const cloudSuite = String(params.env.cloudSuite ?? "M365_BIZ_STANDARD");
  const cloudLabel = cloudSuite === "GOOGLE_WORKSPACE" ? "Google Workspace" : cloudSuite === "M365_BIZ_PREMIUM" ? "Microsoft 365 Business Premium" : "Microsoft 365";
  const scopeSummary = `${hqLocation}の社内業務ネットワーク、全業務端末、および${cloudLabel}一式`;

  // --- Sheet 1: 適用範囲に関する質問事項 ---
  const scopeQuestions = loadScopeQuestions();
  const s1ByRow: Record<number, { no: string; q: string; note: string; ans: string }> = {};
  for (const sq of scopeQuestions) {
    let ans = "";
    if (sq.qNo === "1.") ans = scopeUnit;
    else if (sq.qNo === "3.") ans = sq.autoMapping?.NONE ?? "該当なし";
    else if (sq.qNo === "5." || sq.qNo === "6.") {
      const flags = (params.env.scopeFlags ?? {}) as Record<string, unknown>;
      ans = flags.hasGuestWifi
        ? sq.autoMapping?.HAS_GUEST_OR_OT ?? "来客ゲストWi-Fi（VLAN分離）を対象外"
        : sq.autoMapping?.DEFAULT_NO_EXCLUSION ?? "特記すべき除外なし";
    } else {
      ans = String(sq.template ?? "")
        .replace(/\{\{org_name\}\}/g, orgName)
        .replace(/\{\{scope_unit_label\}\}/g, scopeUnit)
        .replace(/\{\{hq_location\}\}/g, hqLocation)
        .replace(/\{\{primary_cloud_suite\}\}/g, cloudLabel)
        .replace(/\{\{[^}]+\}\}/g, "");
    }
    s1ByRow[sq.excelRow] = {
      no: sq.qNo,
      q: sq.question,
      note: sq.consistencyRule || "SCS-410 第2章（適用範囲の妥当性確認）準拠",
      ans
    };
  }
  s1ByRow[4] = { no: "1-1.", q: "（質問No.1でb.を選択した場合のみ）事業部・部門名及びセキュリティ責任者", note: "a.法人全体の場合は記入不要", ans: "—" };
  s1ByRow[5] = { no: "1-2.", q: "（質問No.1でc.を選択した場合のみ）グループ共通IT基盤の利用有無", note: "a.法人全体の場合は記入不要", ans: "—" };
  s1ByRow[6] = { no: "1-3.", q: "（質問No.1でc.を選択した場合のみ）グループ共通セキュリティ方針の適用有無", note: "a.法人全体の場合は記入不要", ans: "—" };

  const s1RowsXml: string[] = [];
  s1RowsXml.push(`<row r="1" ht="26" customHeight="1">${xlsxInlineCell("A", 1, "【★3・★4共通】適用範囲に関する質問事項", 1)}</row>`);
  s1RowsXml.push(
    `<row r="2" ht="24" customHeight="1">` +
      xlsxInlineCell("A", 2, "No.", 2) +
      xlsxInlineCell("B", 2, "質問", 2) +
      xlsxInlineCell("C", 2, "補足・整合性確認事項", 2) +
      xlsxInlineCell("D", 2, "回答欄", 2) +
      `</row>`
  );
  for (let r = 3; r <= 17; r++) {
    const item = s1ByRow[r] ?? { no: "", q: "", note: "", ans: "" };
    s1RowsXml.push(
      `<row r="${r}" ht="44" customHeight="1">` +
        xlsxInlineCell("A", r, item.no, 3) +
        xlsxInlineCell("B", r, item.q, 3) +
        xlsxInlineCell("C", r, item.note, 3) +
        xlsxInlineCell("D", r, item.ans, 4) +
        `</row>`
    );
  }
  const sheet1Xml =
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
    `<cols><col min="1" max="1" width="8" customWidth="1"/><col min="2" max="2" width="48" customWidth="1"/><col min="3" max="3" width="38" customWidth="1"/><col min="4" max="4" width="68" customWidth="1"/></cols>` +
    `<sheetData>${s1RowsXml.join("")}</sheetData></worksheet>`;

  // --- Sheet 2: 【★3用】アセスメントシート ---
  const headerPairs: Array<[number, string, string, number]> = [
    [1, "1.登録組織に関する情報", "", 2],
    [2, "登録組織の名称", corpNum ? `${orgName}（法人番号：${corpNum}）` : orgName, 4],
    [3, "登録組織の住所", hqLocation, 4],
    [4, "取得単位", scopeUnit, 4],
    [5, "適用範囲", scopeSummary, 4],
    [6, "2.★3確認責任者による確認", "", 2],
    [7, "第4章に基づく妥当性確認結果", "適用される★3要求事項・評価基準を全て満たしていると判断した（確認済）", 5],
    [8, "★3確認責任者の氏名（署名または記名）", params.reviewerName, 5],
    [9, "セキュリティ専門家ID", params.reviewerExpertId, 5],
    [10, "確認日", params.confirmedDate, 5],
    [11, "3.自己適合宣言", "", 2],
    [12, "自己適合宣言文", "上記の取得単位及び適用範囲は、★3要求事項・評価基準に適合していることを宣言する。", 3],
    [13, "参照した要求事項・評価基準のバージョン", "SCS-400 Ver.1.1", 4],
    [14, "参照した自己評価等ガイドのバージョン", "SCS-410 v1.0.1", 4],
    [15, "宣言者の役職・氏名（署名または記名）", `${repTitle} ${repName}`.trim(), 4],
    [16, "宣言日", params.confirmedDate, 4]
  ];

  const s2RowsXml: string[] = [];
  for (const [rNum, lbl, val, valStyle] of headerPairs) {
    s2RowsXml.push(
      `<row r="${rNum}" ht="22" customHeight="1">` +
        xlsxInlineCell("O", rNum, lbl, 2) +
        xlsxInlineCell("P", rNum, val, valStyle) +
        xlsxInlineCell("Q", rNum, "", valStyle) +
        xlsxInlineCell("R", rNum, "", valStyle) +
        `</row>`
    );
  }
  s2RowsXml.push(`<row r="17" ht="26" customHeight="1">${xlsxInlineCell("A", 17, "【★3用】アセスメントシート", 1)}</row>`);
  const colHeaders: Array<[string, string]> = [
    ["A", "大分類No."], ["B", "大分類"], ["C", "中分類No."], ["D", "中分類"],
    ["E", "要求事項No."], ["F", "要求事項名"], ["G", "要求事項"], ["H", "★3/★4"],
    ["I", "評価基準No."], ["J", "評価基準"], ["K", "NIST CSF機能"],
    ["L", "対象外"], ["M", "対象外とする理由"], ["N", "適合基準"],
    ["O", "自己評価方法"], ["P", "自己評価結果"], ["Q", "質問事項"], ["R", "回答欄"]
  ];
  s2RowsXml.push(`<row r="18" ht="28" customHeight="1">${colHeaders.map(([c, t]) => xlsxInlineCell(c, 18, t, 2)).join("")}</row>`);

  const dict = loadRuleDictionary() as unknown as { rules: FullRuleEntry[] };
  const customAnswers = params.decryptedCustomAnswers ?? {};
  const entries: Array<{ rowNum: number; rule: FullRuleEntry; ch: FullRuleEntry["officialChecks"][0]; na: boolean; isDone: boolean; aText: string }> = [];

  for (const rule of dict.rules) {
    const na = isNaForEnv(params.env, rule.criterionId);
    const isDone = params.criterionDone[rule.criterionId] === true;
    const customText = String(customAnswers[rule.criterionId] ?? "").trim();
    const defaultArr = Array.isArray(rule.answerTemplates_ColR?.DEFAULT)
      ? rule.answerTemplates_ColR.DEFAULT
      : [String(rule.answerTemplates_ColR?.DEFAULT ?? "適合確認済")];
    const resolved = customText ? customText.split(" ／ ") : defaultArr.map((x) => String(x).replace(/\{\{org_name\}\}/g, orgName).replace(/\{\{[^}]+\}\}/g, ""));
    let qi = 0;
    for (const ch of rule.officialChecks) {
      let aText = "";
      if (!na && ch.question_Q) {
        aText = resolved[qi] ?? resolved[0] ?? "";
        qi += 1;
      }
      entries.push({ rowNum: ch.row, rule, ch, na, isDone, aText });
    }
  }
  entries.sort((a, b) => a.rowNum - b.rowNum);

  for (const { rowNum, rule, ch, na, isDone, aText } of entries) {
    s2RowsXml.push(
      `<row r="${rowNum}" ht="46" customHeight="1">` +
        xlsxInlineCell("A", rowNum, rule.categoryNo, 3) +
        xlsxInlineCell("B", rowNum, rule.categoryName, 3) +
        xlsxInlineCell("C", rowNum, rule.subCategoryNo, 3) +
        xlsxInlineCell("D", rowNum, rule.subCategoryName, 3) +
        xlsxInlineCell("E", rowNum, rule.requirementNo, 3) +
        xlsxInlineCell("F", rowNum, rule.requirementName, 3) +
        xlsxInlineCell("G", rowNum, rule.requirementText, 3) +
        xlsxInlineCell("H", rowNum, "★3", 3) +
        xlsxInlineCell("I", rowNum, rule.criterionId, 3) +
        xlsxInlineCell("J", rowNum, rule.criterionText, 3) +
        xlsxInlineCell("K", rowNum, rule.nistFunction, 3) +
        xlsxInlineCell("L", rowNum, na ? "○" : "", 4) +
        xlsxInlineCell("M", rowNum, na ? "IT環境に基づき適用対象外" : "", 4) +
        xlsxInlineCell("N", rowNum, ch.conformity_N, 3) +
        xlsxInlineCell("O", rowNum, ch.method_O ?? "", 3) +
        xlsxInlineCell("P", rowNum, na ? "対象外" : isDone ? "適合" : "対策中", 4) +
        xlsxInlineCell("Q", rowNum, ch.question_Q ?? "", 3) +
        xlsxInlineCell("R", rowNum, aText, 4) +
        `</row>`
    );
  }

  const mergeXml = `<mergeCells count="16">${headerPairs.map(([r]) => `<mergeCell ref="P${r}:R${r}"/>`).join("")}</mergeCells>`;
  const sheet2Xml =
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
    `<cols><col min="1" max="1" width="7" customWidth="1"/><col min="2" max="2" width="16" customWidth="1"/><col min="3" max="3" width="8" customWidth="1"/><col min="4" max="4" width="18" customWidth="1"/><col min="5" max="5" width="10" customWidth="1"/><col min="6" max="6" width="20" customWidth="1"/><col min="7" max="7" width="28" customWidth="1"/><col min="8" max="8" width="7" customWidth="1"/><col min="9" max="9" width="11" customWidth="1"/><col min="10" max="10" width="32" customWidth="1"/><col min="11" max="11" width="12" customWidth="1"/><col min="12" max="12" width="8" customWidth="1"/><col min="13" max="13" width="28" customWidth="1"/><col min="14" max="14" width="34" customWidth="1"/><col min="15" max="15" width="36" customWidth="1"/><col min="16" max="16" width="12" customWidth="1"/><col min="17" max="17" width="36" customWidth="1"/><col min="18" max="18" width="58" customWidth="1"/></cols>` +
    `<sheetData>${s2RowsXml.join("")}</sheetData>${mergeXml}</worksheet>`;

  // Compute canonical sheets SHA-256 and sign Final Attestation Manifest (Hybrid Ed25519 + ML-DSA-65)
  const sheetsSha256 = crypto.createHash("sha256").update(sheet1Xml, "utf8").update("\n").update(sheet2Xml, "utf8").digest("hex");
  const manifest: FinalAttestationManifest = {
    blindCaseId: params.blindCaseId,
    confirmedDate: params.confirmedDate,
    ruleDictionaryVersion: params.ruleDictionaryVersion,
    reviewerName: params.reviewerName,
    reviewerExpertId: params.reviewerExpertId,
    sheetsSha256,
    reviewerApprovalSha256: params.reviewerApprovalSha256
  };
  const attestation = signCanonicalManifest(manifest, params.signingKeys);

  // --- Sheet 3: 耐量子ハイブリッド電子署名 検証票 ---
  const sigRows: Array<[string, string]> = [
    ["検証項目", "値"],
    ["匿名案件ID", params.blindCaseId],
    ["確認日", params.confirmedDate],
    ["★3確認責任者", params.reviewerName],
    ["登録資格ID", params.reviewerExpertId],
    ["評価基準バージョン", params.ruleDictionaryVersion],
    ["Sheet1+Sheet2 SHA-256", sheetsSha256],
    ["署名アルゴリズム", attestation.signature.algorithm],
    ["公開鍵ID (keyId)", attestation.signature.keyId],
    ["署名時刻 (UTC)", attestation.signature.signedAt],
    ["Manifest SHA-256", attestation.signature.manifestSha256],
    ["Ed25519 署名 (Base64)", attestation.signature.ed25519SigB64],
    ["ML-DSA-65 / NIST FIPS 204 署名 (Base64)", attestation.signature.mlDsa65SigB64],
    ["公開検証方法", "同時に保存された .scs-attestation.json を確認ポータルの /verify ページで検証できます。"]
  ];
  const s3RowsXml = sigRows.map(([k, v], i) => {
    const r = i + 1;
    const st = i === 0 ? 2 : 3;
    return `<row r="${r}" ht="${i >= 11 && i <= 12 ? 56 : 24}" customHeight="1">${xlsxInlineCell("A", r, k, 2)}${xlsxInlineCell("B", r, v, st)}</row>`;
  });
  const sheet3Xml =
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
    `<cols><col min="1" max="1" width="36" customWidth="1"/><col min="2" max="2" width="110" customWidth="1"/></cols>` +
    `<sheetData>${s3RowsXml.join("")}</sheetData></worksheet>`;

  const stylesXml =
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
    `<fonts count="3"><font><sz val="10"/><name val="Yu Gothic"/></font><font><b/><sz val="10"/><name val="Yu Gothic"/></font><font><b/><sz val="13"/><name val="Yu Gothic"/></font></fonts>` +
    `<fills count="5"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFE2E8F0"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FFF0FDFA"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FFDCFCE7"/></patternFill></fill></fills>` +
    `<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border><border><left style="thin"><color rgb="FF94A3B8"/></left><right style="thin"><color rgb="FF94A3B8"/></right><top style="thin"><color rgb="FF94A3B8"/></top><bottom style="thin"><color rgb="FF94A3B8"/></bottom><diagonal/></border></borders>` +
    `<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>` +
    `<cellXfs count="6">` +
    `<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>` +
    `<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/>` +
    `<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>` +
    `<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>` +
    `<xf numFmtId="0" fontId="0" fillId="3" borderId="1" xfId="0" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>` +
    `<xf numFmtId="0" fontId="1" fillId="4" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>` +
    `</cellXfs></styleSheet>`;

  const workbookXml =
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
    `<sheets>` +
    `<sheet name="【★3・★4共通】適用範囲に関する質問事項" sheetId="1" r:id="rId1"/>` +
    `<sheet name="【★3用】アセスメントシート" sheetId="2" r:id="rId2"/>` +
    `<sheet name="【検証票】耐量子ハイブリッド署名" sheetId="3" r:id="rId3"/>` +
    `</sheets></workbook>`;

  const wbRelsXml =
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
    `<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>` +
    `<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>` +
    `<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet3.xml"/>` +
    `<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>` +
    `</Relationships>`;

  const rootRelsXml =
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
    `<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>` +
    `</Relationships>`;

  const contentTypesXml =
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
    `<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
    `<Default Extension="xml" ContentType="application/xml"/>` +
    `<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
    `<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>` +
    `<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>` +
    `<Override PartName="/xl/worksheets/sheet3.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>` +
    `<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>` +
    `</Types>`;

  const xlsxBuffer = buildStoreZipBuffer([
    { name: "[Content_Types].xml", content: contentTypesXml },
    { name: "_rels/.rels", content: rootRelsXml },
    { name: "xl/workbook.xml", content: workbookXml },
    { name: "xl/_rels/workbook.xml.rels", content: wbRelsXml },
    { name: "xl/styles.xml", content: stylesXml },
    { name: "xl/worksheets/sheet1.xml", content: sheet1Xml },
    { name: "xl/worksheets/sheet2.xml", content: sheet2Xml },
    { name: "xl/worksheets/sheet3.xml", content: sheet3Xml }
  ]);

  const safeOrg = orgName.replace(/[\\/:*?"<>|]/g, "_").slice(0, 60) || "organization";
  return {
    xlsxBuffer,
    filename: `SCS-410AP_★3確認済_${safeOrg}_${params.confirmedDate}.xlsx`,
    attestation
  };
}

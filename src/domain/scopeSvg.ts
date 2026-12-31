function xmlEsc(v: unknown): string {
  return String(v ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const CLOUD_LABEL: Record<string, string> = {
  M365_BIZ_STANDARD: "Microsoft 365",
  M365_BIZ_PREMIUM: "Microsoft 365 Business Premium",
  GOOGLE_WORKSPACE: "Google Workspace",
  OTHER_SAAS: "業務クラウドサービス"
};

const OS_LABEL: Record<string, string> = {
  WIN11_DEFENDER: "Windows 11 + Defender",
  WIN11_EDR: "Windows 11 + 法人EDR",
  MACOS_STANDARD: "macOS",
  MIXED_WIN_MAC: "Windows 11 / macOS"
};

const BOUNDARY_LABEL: Record<string, string> = {
  UTM_MANAGED: "境界UTM（マネージド）",
  ROUTER_FW_STANDARD: "ルータ／ファイアウォール"
};

/**
 * Generates an anonymized SCS-410 network boundary diagram entirely server-side.
 * Never trusts client-supplied SVG markup and contains zero company PII.
 */
export function buildScrubbedScopeSvg(params: {
  cloudSuite: string;
  endpointOs: string;
  networkBoundary: string;
  serverInfra: string;
  hasGuestWifi: boolean;
}): string {
  const cloud = xmlEsc(CLOUD_LABEL[params.cloudSuite] || "業務クラウド");
  const os = xmlEsc(OS_LABEL[params.endpointOs] || "業務端末");
  const boundary = xmlEsc(BOUNDARY_LABEL[params.networkBoundary] || "境界機器");
  const server = xmlEsc(params.serverInfra === "NO_ONPREM_SERVER" ? "オンプレサーバなし" : "自社管理サーバあり");
  const guest = params.hasGuestWifi
    ? '<rect x="520" y="180" width="150" height="58" rx="8" fill="#f1f5f9" stroke="#64748b" stroke-dasharray="4 3"/><text x="595" y="206" text-anchor="middle" font-size="11" fill="#334155">来客ゲストWi-Fi</text><text x="595" y="223" text-anchor="middle" font-size="10" fill="#64748b">(VLAN分離・範囲外)</text>'
    : "";

  return [
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 260" width="720" height="260" role="img" aria-label="匿名化済ネットワーク境界図">',
    '<rect x="0" y="0" width="720" height="260" fill="#f8fafc"/>',
    '<rect x="20" y="20" width="465" height="220" rx="12" fill="#eff6ff" stroke="#0f2a4a" stroke-width="2" stroke-dasharray="6 4"/>',
    '<text x="36" y="42" font-size="12" font-weight="bold" fill="#0f2a4a">[申請組織] 適用範囲（匿名構成図）</text>',
    `<rect x="44" y="64" width="190" height="68" rx="8" fill="#ffffff" stroke="#0d7a5f" stroke-width="1.5"/><text x="139" y="92" text-anchor="middle" font-size="12" font-weight="bold" fill="#0f2a4a">業務端末群</text><text x="139" y="112" text-anchor="middle" font-size="11" fill="#475569">${os}</text>`,
    `<rect x="268" y="64" width="190" height="68" rx="8" fill="#ffffff" stroke="#0f2a4a" stroke-width="1.5"/><text x="363" y="92" text-anchor="middle" font-size="12" font-weight="bold" fill="#0f2a4a">${boundary}</text><text x="363" y="112" text-anchor="middle" font-size="11" fill="#475569">不要ポート遮断・ログ</text>`,
    `<rect x="44" y="156" width="414" height="58" rx="8" fill="#ffffff" stroke="#94a3b8"/><text x="251" y="182" text-anchor="middle" font-size="11" fill="#334155">${server}</text><text x="251" y="199" text-anchor="middle" font-size="10" fill="#64748b">社内ネットワーク内（IP・社名除去済）</text>`,
    `<rect x="520" y="64" width="175" height="90" rx="8" fill="#ecfdf5" stroke="#0d7a5f" stroke-width="1.5"/><text x="607" y="98" text-anchor="middle" font-size="12" font-weight="bold" fill="#065f46">業務クラウド</text><text x="607" y="118" text-anchor="middle" font-size="11" fill="#047857">${cloud}</text><text x="607" y="136" text-anchor="middle" font-size="10" fill="#047857">MFA必須</text>`,
    '<line x1="234" y1="98" x2="268" y2="98" stroke="#0f2a4a" stroke-width="2"/>',
    '<line x1="458" y1="98" x2="520" y2="98" stroke="#0d7a5f" stroke-width="2"/>',
    guest,
    "</svg>"
  ].join("");
}

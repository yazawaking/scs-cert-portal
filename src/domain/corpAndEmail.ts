import dns from "node:dns/promises";

// 100+ free webmail and disposable email domains blocked for corporate SCS submissions.
export const BLOCKED_EMAIL_DOMAINS: ReadonlySet<string> = new Set([
  // Major free webmail
  "gmail.com", "googlemail.com", "yahoo.co.jp", "yahoo.com", "ymail.com",
  "rocketmail.com", "icloud.com", "me.com", "mac.com", "outlook.com",
  "outlook.jp", "hotmail.com", "hotmail.co.jp", "live.com", "live.jp",
  "msn.com", "aol.com", "aol.jp", "zoho.com", "zohomail.com",
  "proton.me", "protonmail.com", "pm.me", "tutanota.com", "tuta.io",
  "gmx.com", "gmx.net", "gmx.de", "mail.com", "yandex.com", "yandex.ru",
  "mail.ru", "inbox.ru", "bk.ru", "list.ru", "qq.com", "163.com", "126.com",
  "sina.com", "sohu.com", "naver.com", "daum.net", "hanmail.net",
  // JP consumer ISP / carrier / free mail
  "docomo.ne.jp", "ezweb.ne.jp", "au.com", "softbank.ne.jp", "i.softbank.jp",
  "ymobile.ne.jp", "uqmobile.jp", "rakumail.jp", "excite.co.jp", "infoseek.jp",
  "nifty.com", "ocn.ne.jp", "plala.or.jp", "biglobe.ne.jp", "so-net.ne.jp",
  "dion.ne.jp", "jcom.home.ne.jp", "livedoor.com", "goo.ne.jp", "hatena.ne.jp",
  "sute.jp", "merry.pink", "ruru.be", "fuwamofu.com", "svk.jp", "mofu.be",
  // Disposable / temp mail
  "mailinator.com", "guerrillamail.com", "guerrillamail.net", "guerrillamail.org",
  "guerrillamail.biz", "sharklasers.com", "grr.la", "pokemail.net",
  "10minutemail.com", "10minutemail.net", "10minutemail.co.jp", "20minutemail.com",
  "tempmail.com", "temp-mail.org", "temp-mail.io", "tempail.com", "tmpmail.org",
  "tmpmail.net", "throwawaymail.com", "throwaway.email", "yopmail.com", "yopmail.fr",
  "yopmail.net", "getnada.com", "nada.email", "mohmal.com", "dispostable.com",
  "trashmail.com", "trashmail.net", "trashmail.org", "fakeinbox.com",
  "maildrop.cc", "getairmail.com", "mintemail.com", "mytemp.email",
  "mailnesia.com", "emailondeck.com", "burnermail.io", "discard.email",
  "spamgourmet.com", "harakirimail.com", "jetable.org", "inboxbear.com",
  "moakt.com", "mailcatch.com", "generator.email", "crazymailing.com",
  "emailfake.com", "fakemail.net", "tempr.email", "dropmail.me",
  "guerrillamailblock.com", "spam4.me", "bccto.me", "chacuo.net"
]);

const DISPOSABLE_SUBSTRING_PATTERNS = [
  /(^|\.)tempmail\./,
  /(^|\.)temp-mail\./,
  /(^|\.)10minutemail\./,
  /(^|\.)throwaway/,
  /(^|\.)guerrillamail\./,
  /(^|\.)yopmail\./,
  /(^|\.)trashmail\./
];

export function calcCorpNumCheckDigit(twelveDigits: string): number {
  let sum = 0;
  for (let n = 1; n <= 12; n++) {
    const p = Number.parseInt(twelveDigits[12 - n], 10);
    const w = n % 2 === 1 ? 1 : 2;
    sum += p * w;
  }
  return 9 - (sum % 9);
}

export function normalizeCorporateNumber(numStr: unknown): string {
  return String(numStr ?? "").replace(/[-\s]/g, "").trim();
}

export function isValidCorporateNumber(numStr: unknown): boolean {
  const s = normalizeCorporateNumber(numStr);
  if (!/^[1-9]\d{12}$/.test(s)) return false;
  return Number.parseInt(s[0], 10) === calcCorpNumCheckDigit(s.slice(1));
}

export function extractEmailDomain(email: unknown): string | null {
  const s = String(email ?? "").trim().toLowerCase();
  if (s.length === 0 || s.length > 320) return null;
  const m = s.match(/^[^\s@]+@([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)$/);
  if (!m) return null;
  const domain = m[1];
  if (!/\.[a-z]{2,}$/.test(domain)) return null;
  return domain;
}

export function isBlockedEmailDomain(domain: string): boolean {
  const d = domain.trim().toLowerCase();
  if (BLOCKED_EMAIL_DOMAINS.has(d)) return true;
  return DISPOSABLE_SUBSTRING_PATTERNS.some((re) => re.test(d));
}

export function isCorporateDomainEmail(email: unknown): boolean {
  const domain = extractEmailDomain(email);
  if (!domain) return false;
  return !isBlockedEmailDomain(domain);
}

export type MxResolver = (domain: string) => Promise<Array<{ exchange: string; priority: number }>>;

export async function verifyDomainHasMx(
  domain: string,
  resolver: MxResolver = (d) => dns.resolveMx(d)
): Promise<boolean> {
  try {
    const records = await resolver(domain);
    return Array.isArray(records) && records.some((r) => Boolean(r && r.exchange));
  } catch {
    return false;
  }
}

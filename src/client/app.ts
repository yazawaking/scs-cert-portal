import { initializeApp } from "firebase/app";
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  User
} from "firebase/auth";
import { doc, getFirestore, setDoc } from "firebase/firestore";
import firebaseConfig from "../../firebase-applet-config.json";

declare global {
  interface Window {
    turnstile?: {
      render: (container: HTMLElement | string, params: Record<string, unknown>) => string;
      reset: (widgetId?: string) => void;
    };
  }
}

type EvidenceSlotId = "ev_mfa" | "ev_backup" | "ev_endpoint" | "ev_router";

interface SlotMeta {
  id: EvidenceSlotId;
  title: string;
  required: boolean;
  guide: string;
}

const EVIDENCE_SLOTS: SlotMeta[] = [
  { id: "ev_mfa", title: "① 多要素認証（MFA）設定画面", required: true, guide: "全社MFA有効化が分かる設定画面（テナント名・個人名を黒塗り）" },
  { id: "ev_backup", title: "② バックアップ設定・世代管理画面", required: true, guide: "日次自動バックアップ・分離保管が分かる画面" },
  { id: "ev_endpoint", title: "③ 端末保護（Defender/EDR）画面", required: true, guide: "リアルタイム保護・定義最新が分かる画面" },
  { id: "ev_router", title: "④ ルータ／UTM 境界設定画面（任意）", required: false, guide: "不要ポート閉鎖・ファーム最新が分かる画面" }
];

interface PreparedEvidence {
  slot_id: EvidenceSlotId;
  jpeg_b64: string;
  dataUrl: string;
  byteLength: number;
  redaction_count: number;
  user_confirmed_no_pii: boolean;
}

interface PreflightResponse {
  ok: boolean;
  ruleDictionaryVersion: string;
  preflight: { applicableCriteria: number; clearedCriteria: number; naCriteria: number };
  companyPreview: { orgName: string; corporateNumber: string; deptEmailDomain: string; lastInspectionDate: string };
  scrubbedPreview: {
    customAnswersCount: number;
    customAnswersScrubbed: Record<string, string>;
    scopeDiagramSvgScrubbed: string;
  };
}

interface RejectionPreset {
  code: string;
  label: string;
}

interface ReviewerQueueItem {
  blind_case_id: string;
  lane: string;
  created_date_bucket: string;
  evidence_count: number;
  deterministic_score: number;
  flags: string[];
  summary_lines: string[];
  recommended_minutes: number;
}

enum OperationType {
  WRITE = "write"
}

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);
const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);

let loadedHandoff: Record<string, unknown> | null = null;
let preflightData: PreflightResponse | null = null;
let turnstileSiteKey = "1x00000000000000000000AA";
let turnstileIsTestKey = true;
let turnstileWidgetId: string | null = null;
let turnstileToken = "";
let pickupTurnstileWidgetId: string | null = null;
let pickupTurnstileToken = "";
let pickupKeyFromHash = "";
let lastReceiptText = "";
let lastReceiptUrl = "";
let rejectionPresets: RejectionPreset[] = [];
let reviewerQueue: ReviewerQueueItem[] = [];
let activeReviewerCaseId = "";

const evidenceMap = new Map<EvidenceSlotId, PreparedEvidence>();

// Redaction Modal State
let activeSlotId: EvidenceSlotId | null = null;
let activeImage: HTMLImageElement | null = null;
let activeRects: Array<{ x: number; y: number; w: number; h: number }> = [];
let dragStart: { x: number; y: number } | null = null;

function handleFirestoreError(error: unknown, operationType: OperationType, path: string | null): void {
  const u = auth.currentUser;
  const errInfo = {
    error: error instanceof Error ? error.message : String(error),
    operationType,
    path,
    authInfo: {
      userId: u?.uid ?? null,
      email: u?.email ?? null,
      emailVerified: u?.emailVerified ?? null
    }
  };
  console.error("Firestore Error: ", JSON.stringify(errInfo));
}

function showAlert(msg: string, type: "error" | "ok" | "warn" = "error"): void {
  const el = document.getElementById("global-alert");
  if (!el) return;
  el.textContent = msg;
  el.className = "alert" + (type === "ok" ? " alert-ok" : type === "warn" ? " alert-warn" : "");
}

function clearAlert(): void {
  const el = document.getElementById("global-alert");
  if (el) el.className = "alert hidden";
}

function showSignInFallback(): void {
  const box = document.getElementById("signin-fallback");
  const link = document.getElementById("open-standalone-link") as HTMLAnchorElement | null;
  if (!box || !link) return;
  const standaloneUrl = new URL(window.location.href);
  if (standaloneUrl.hostname === "127.0.0.1") standaloneUrl.hostname = "localhost";
  link.href = standaloneUrl.toString();
  box.classList.remove("hidden");
}

function switchView(viewId: "view-gate" | "view-apply" | "view-complete" | "view-pickup" | "view-reviewer" | "view-verify"): void {
  for (const id of ["view-gate", "view-apply", "view-complete", "view-pickup", "view-reviewer", "view-verify"]) {
    document.getElementById(id)?.classList.toggle("hidden", id !== viewId);
  }
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function normalizeLocalhostBeforeAuth(): boolean {
  const url = new URL(window.location.href);
  if (url.hostname === "127.0.0.1") {
    url.hostname = "localhost";
    window.location.replace(url.toString());
    return true;
  }
  return false;
}

async function performGoogleSignIn(): Promise<User | null> {
  if (normalizeLocalhostBeforeAuth()) return null;
  if (window.self !== window.top) showSignInFallback();
  try {
    const res = await signInWithPopup(auth, new GoogleAuthProvider());
    document.getElementById("signin-fallback")?.classList.add("hidden");
    return res.user;
  } catch (err) {
    const code = (err as { code?: string })?.code ?? "";
    if (
      code === "auth/popup-blocked" ||
      code === "auth/popup-closed-by-user" ||
      code === "auth/cancelled-popup-request" ||
      code === "auth/unauthorized-domain"
    ) {
      showSignInFallback();
    }
    showAlert("Googleアカウントでのサインインが完了しませんでした。ポップアップ設定をご確認の上お試しください。");
    return null;
  }
}

async function recordConsentInVaultA(user: User): Promise<void> {
  const path = `users_private/${user.uid}`;
  try {
    await setDoc(
      doc(db, "users_private", user.uid),
      {
        uid: user.uid,
        email: user.email ?? "",
        agreedTermsVersion: "2027-01-v2",
        updatedAt: new Date().toISOString()
      },
      { merge: true }
    );
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, path);
  }
}

function updateAuthUI(user: User | null): void {
  const signInBtn = document.getElementById("btn-header-signin");
  const signOutBtn = document.getElementById("btn-header-signout");
  const chip = document.getElementById("auth-user-chip");
  if (user) {
    signInBtn?.classList.add("hidden");
    signOutBtn?.classList.remove("hidden");
    if (chip) {
      chip.textContent = user.email ?? "サインイン済";
      chip.classList.remove("hidden");
    }
    if (window.location.pathname === "/reviewer") {
      void initReviewerCockpit();
    }
  } else {
    signInBtn?.classList.remove("hidden");
    signOutBtn?.classList.add("hidden");
    chip?.classList.add("hidden");
    document.getElementById("reviewer-signin-gate")?.classList.remove("hidden");
    document.getElementById("reviewer-workspace")?.classList.add("hidden");
    document.getElementById("reviewer-badge")?.classList.add("hidden");
  }
}

async function loadPublicConfig(): Promise<void> {
  try {
    const res = await fetch("/api/v1/config");
    if (!res.ok) return;
    const cfg = (await res.json()) as {
      turnstileSiteKey?: string;
      turnstileIsTestKey?: boolean;
      product1Url?: string;
      rejectionPresets?: RejectionPreset[];
    };
    if (cfg.turnstileSiteKey) turnstileSiteKey = cfg.turnstileSiteKey;
    turnstileIsTestKey = Boolean(cfg.turnstileIsTestKey);
    if (Array.isArray(cfg.rejectionPresets)) rejectionPresets = cfg.rejectionPresets;
    if (cfg.product1Url) {
      const link = document.getElementById("link-product1") as HTMLAnchorElement | null;
      if (link) link.href = cfg.product1Url;
    }
    const note = document.getElementById("turnstile-note");
    if (note && turnstileIsTestKey) {
      note.textContent = "※ 検証用ロボット確認モードで動作中です。";
    }
  } catch {
    // keep defaults
  }
}

function mountTurnstile(): void {
  const container = document.getElementById("turnstile-container");
  if (!container) return;
  if (!window.turnstile) {
    window.setTimeout(mountTurnstile, 300);
    return;
  }
  if (turnstileWidgetId) return;
  turnstileWidgetId = window.turnstile.render(container, {
    sitekey: turnstileSiteKey,
    action: "submit_case",
    callback: (token: string) => { turnstileToken = token; },
    "expired-callback": () => { turnstileToken = ""; },
    "error-callback": () => { turnstileToken = ""; }
  });
}

function mountPickupTurnstile(): void {
  const wrap = document.getElementById("pickup-turnstile-wrap");
  const container = document.getElementById("pickup-turnstile-container");
  if (!wrap || !container) return;
  wrap.classList.remove("hidden");
  if (!window.turnstile) {
    window.setTimeout(mountPickupTurnstile, 300);
    return;
  }
  if (pickupTurnstileWidgetId) return;
  pickupTurnstileWidgetId = window.turnstile.render(container, {
    sitekey: turnstileSiteKey,
    action: "pickup_redeem",
    callback: (token: string) => { pickupTurnstileToken = token; },
    "expired-callback": () => { pickupTurnstileToken = ""; },
    "error-callback": () => { pickupTurnstileToken = ""; }
  });
}

function renderEvidenceSlots(): void {
  const wrap = document.getElementById("evidence-slots");
  if (!wrap) return;
  wrap.textContent = "";

  for (const slot of EVIDENCE_SLOTS) {
    const prepared = evidenceMap.get(slot.id);
    const card = document.createElement("div");
    card.className = "evidence-card" + (prepared ? " ready" : "");

    const badge = document.createElement("span");
    badge.className = "evidence-badge" + (slot.required ? "" : " opt");
    badge.textContent = slot.required ? "必須" : "任意";
    card.appendChild(badge);

    const title = document.createElement("strong");
    title.textContent = slot.title;
    card.appendChild(title);

    const guide = document.createElement("p");
    guide.className = "helper small";
    guide.textContent = slot.guide;
    card.appendChild(guide);

    if (prepared) {
      const img = document.createElement("img");
      img.className = "evidence-thumb";
      img.src = prepared.dataUrl;
      img.alt = `${slot.title} 黒塗りプレビュー`;
      card.appendChild(img);

      const meta = document.createElement("p");
      meta.className = "helper small";
      meta.textContent = `準備完了: ${Math.round(prepared.byteLength / 1024)}KB / 黒塗り ${prepared.redaction_count} 箇所`;
      card.appendChild(meta);

      const chkLabel = document.createElement("label");
      chkLabel.className = "evidence-check";
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.checked = prepared.user_confirmed_no_pii;
      chk.addEventListener("change", () => { prepared.user_confirmed_no_pii = chk.checked; });
      const chkSpan = document.createElement("span");
      chkSpan.textContent = "個人情報・メール・IPが含まれていないことを確認しました";
      chkLabel.append(chk, chkSpan);
      card.appendChild(chkLabel);
    }

    const input = document.createElement("input");
    input.type = "file";
    input.accept = "image/*";
    input.className = "sr-only";
    input.addEventListener("change", () => {
      const file = input.files?.[0];
      if (file) openRedactionModal(slot.id, file);
      input.value = "";
    });
    card.appendChild(input);

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = prepared ? "btn btn-sm btn-outline" : "btn btn-sm btn-primary";
    btn.textContent = prepared ? "画像を差し替えて黒塗り編集" : "画像を選んで黒塗り編集";
    btn.addEventListener("click", () => input.click());
    card.appendChild(btn);

    wrap.appendChild(card);
  }
}

function redrawRedactionCanvas(): void {
  const canvas = document.getElementById("redact-canvas") as HTMLCanvasElement | null;
  if (!canvas || !activeImage) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.drawImage(activeImage, 0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#000000";
  for (const r of activeRects) ctx.fillRect(r.x, r.y, r.w, r.h);
}

function openRedactionModal(slotId: EvidenceSlotId, file: File): void {
  const reader = new FileReader();
  reader.onload = () => {
    const img = new Image();
    img.onload = () => {
      const maxDim = 1280;
      const scale = Math.min(1, maxDim / Math.max(img.naturalWidth, img.naturalHeight));
      const canvas = document.getElementById("redact-canvas") as HTMLCanvasElement | null;
      if (!canvas) return;
      canvas.width = Math.max(1, Math.round(img.naturalWidth * scale));
      canvas.height = Math.max(1, Math.round(img.naturalHeight * scale));
      activeSlotId = slotId;
      activeImage = img;
      activeRects = [];
      redrawRedactionCanvas();
      document.getElementById("redact-modal")?.classList.remove("hidden");
    };
    img.onerror = () => showAlert("画像の読み込みに失敗しました。別の画像をお試しください。");
    img.src = String(reader.result);
  };
  reader.readAsDataURL(file);
}

function getCanvasPoint(canvas: HTMLCanvasElement, clientX: number, clientY: number): { x: number; y: number } {
  const rect = canvas.getBoundingClientRect();
  return {
    x: ((clientX - rect.left) / rect.width) * canvas.width,
    y: ((clientY - rect.top) / rect.height) * canvas.height
  };
}

async function compressCanvasUnder180KB(sourceCanvas: HTMLCanvasElement): Promise<{ blob: Blob; dataUrl: string }> {
  const targetMax = 175 * 1024;
  let scale = 1.0;
  for (let attempt = 0; attempt < 6; attempt++) {
    const work = document.createElement("canvas");
    work.width = Math.max(160, Math.round(sourceCanvas.width * scale));
    work.height = Math.max(120, Math.round(sourceCanvas.height * scale));
    const ctx = work.getContext("2d");
    if (!ctx) throw new Error("Canvas context unavailable");
    ctx.drawImage(sourceCanvas, 0, 0, work.width, work.height);
    for (const q of [0.78, 0.65, 0.52, 0.42]) {
      const blob = await new Promise<Blob | null>((resolve) => work.toBlob(resolve, "image/jpeg", q));
      if (blob && blob.size <= targetMax) {
        const dataUrl = await new Promise<string>((resolve) => {
          const r = new FileReader();
          r.onload = () => resolve(String(r.result));
          r.readAsDataURL(blob);
        });
        return { blob, dataUrl };
      }
    }
    scale *= 0.78;
  }
  throw new Error("画像を180KB以下に圧縮できませんでした。トリミングしてお試しください。");
}

function bindRedactionCanvasEvents(): void {
  const canvas = document.getElementById("redact-canvas") as HTMLCanvasElement | null;
  if (!canvas) return;
  canvas.addEventListener("pointerdown", (e) => {
    canvas.setPointerCapture(e.pointerId);
    dragStart = getCanvasPoint(canvas, e.clientX, e.clientY);
  });
  canvas.addEventListener("pointermove", (e) => {
    if (!dragStart) return;
    const p = getCanvasPoint(canvas, e.clientX, e.clientY);
    redrawRedactionCanvas();
    const ctx = canvas.getContext("2d");
    if (ctx) {
      ctx.fillStyle = "rgba(0,0,0,0.65)";
      ctx.fillRect(dragStart.x, dragStart.y, p.x - dragStart.x, p.y - dragStart.y);
    }
  });
  canvas.addEventListener("pointerup", (e) => {
    if (!dragStart) return;
    const p = getCanvasPoint(canvas, e.clientX, e.clientY);
    const w = p.x - dragStart.x;
    const h = p.y - dragStart.y;
    if (Math.abs(w) > 6 && Math.abs(h) > 6) {
      activeRects.push({ x: Math.min(dragStart.x, p.x), y: Math.min(dragStart.y, p.y), w: Math.abs(w), h: Math.abs(h) });
    }
    dragStart = null;
    redrawRedactionCanvas();
  });
  document.getElementById("btn-redact-undo")?.addEventListener("click", () => { activeRects.pop(); redrawRedactionCanvas(); });
  document.getElementById("btn-redact-clear")?.addEventListener("click", () => { activeRects = []; redrawRedactionCanvas(); });
  document.getElementById("btn-redact-close")?.addEventListener("click", () => { document.getElementById("redact-modal")?.classList.add("hidden"); });
  document.getElementById("btn-redact-save")?.addEventListener("click", async () => {
    if (!activeSlotId) return;
    try {
      const { blob, dataUrl } = await compressCanvasUnder180KB(canvas);
      const b64 = dataUrl.split(",")[1] ?? "";
      evidenceMap.set(activeSlotId, {
        slot_id: activeSlotId,
        jpeg_b64: b64,
        dataUrl,
        byteLength: blob.size,
        redaction_count: activeRects.length,
        user_confirmed_no_pii: activeRects.length >= 1
      });
      document.getElementById("redact-modal")?.classList.add("hidden");
      renderEvidenceSlots();
      clearAlert();
    } catch (err) {
      showAlert(err instanceof Error ? err.message : "画像保存に失敗しました。");
    }
  });
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBlob(b64: string, mime: string): Blob {
  const bin = atob(b64);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return new Blob([arr], { type: mime });
}

function triggerDownload(blob: Blob, filename: string): void {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

function generateBlindCaseIdClient(): string {
  const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return `CASE-${out}`;
}

async function encryptIdentityWithWebCrypto(
  identityObj: Record<string, unknown>,
  blindCaseId: string
): Promise<{
  kPickupB64Url: string;
  envelope: { algorithm: "AES-256-GCM"; iv_b64: string; ciphertext_b64: string; aad: string };
}> {
  const rawKey = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["encrypt"]);
  const enc = new TextEncoder();
  const cipherBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: enc.encode(blindCaseId) },
    key,
    enc.encode(JSON.stringify(identityObj))
  );
  return {
    kPickupB64Url: bytesToBase64(rawKey).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, ""),
    envelope: {
      algorithm: "AES-256-GCM",
      iv_b64: bytesToBase64(iv),
      ciphertext_b64: bytesToBase64(new Uint8Array(cipherBuf)),
      aad: blindCaseId
    }
  };
}

async function handleHandoffFile(file: File): Promise<void> {
  clearAlert();
  if (file.size > 512 * 1024) {
    showAlert("引き継ぎファイルサイズが上限（512KB）を超えています。");
    return;
  }
  const text = await file.text();
  try {
    const res = await fetch("/api/v1/handoff/preflight", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: text
    });
    const data = (await res.json()) as PreflightResponse & { message?: string };
    if (!res.ok || !data.ok) {
      showAlert(data.message ?? "引き継ぎファイルの検証に失敗しました。");
      return;
    }
    loadedHandoff = JSON.parse(text) as Record<string, unknown>;
    preflightData = data;
    renderPreflightPreview(data);
    renderEvidenceSlots();
    switchView("view-apply");
    mountTurnstile();
  } catch {
    showAlert("サーバーとの通信に失敗しました。時間をおいて再度お試しください。");
  }
}

function renderPreflightPreview(data: PreflightResponse): void {
  const sum = document.getElementById("preflight-summary");
  if (sum) {
    sum.textContent = "";
    for (const it of [
      { label: "確認済★3基準", value: `${data.preflight.clearedCriteria} / ${data.preflight.applicableCriteria}（免除 ${data.preflight.naCriteria}）` },
      { label: "申請法人名（内部保持のみ）", value: data.companyPreview.orgName },
      { label: "法人番号（検査数字OK）", value: data.companyPreview.corporateNumber },
      { label: "法人メールドメイン", value: data.companyPreview.deptEmailDomain }
    ]) {
      const box = document.createElement("div");
      box.className = "summary-item";
      const lbl = document.createElement("div");
      lbl.className = "summary-label";
      lbl.textContent = it.label;
      const val = document.createElement("div");
      val.className = "summary-value";
      val.textContent = it.value;
      box.append(lbl, val);
      sum.appendChild(box);
    }
  }
  const img = document.getElementById("scrubbed-svg-img") as HTMLImageElement | null;
  if (img) img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(data.scrubbedPreview.scopeDiagramSvgScrubbed);
  const countEl = document.getElementById("scrub-count");
  if (countEl) countEl.textContent = String(data.scrubbedPreview.customAnswersCount);
  const notes = document.getElementById("scrubbed-notes-list");
  if (notes) {
    notes.textContent = "";
    const entries = Object.entries(data.scrubbedPreview.customAnswersScrubbed);
    if (entries.length === 0) {
      const p = document.createElement("p");
      p.className = "helper small";
      p.textContent = "自由記述の補足回答はありません。";
      notes.appendChild(p);
    } else {
      for (const [cid, txt] of entries) {
        const row = document.createElement("div");
        row.className = "scrub-note-row";
        const strong = document.createElement("strong");
        strong.textContent = `[${cid}] `;
        const span = document.createElement("span");
        span.textContent = txt;
        row.append(strong, span);
        notes.appendChild(row);
      }
    }
  }
}

async function handleSubmitCase(): Promise<void> {
  clearAlert();
  if (!loadedHandoff || !preflightData) {
    showAlert("引き継ぎファイルが読み込まれていません。");
    return;
  }
  const truth = (document.getElementById("chk-truth") as HTMLInputElement | null)?.checked;
  const nonWarranty = (document.getElementById("chk-nonwarranty") as HTMLInputElement | null)?.checked;
  const asyncFree = (document.getElementById("chk-async") as HTMLInputElement | null)?.checked;
  const telemetry = (document.getElementById("chk-telemetry") as HTMLInputElement | null)?.checked;
  if (!truth || !nonWarranty || !asyncFree || !telemetry) {
    showAlert("提出前の確認事項（全4項目・匿名統計利用同意を含む）にチェックを入れてください。");
    return;
  }
  for (const reqSlot of ["ev_mfa", "ev_backup", "ev_endpoint"] as EvidenceSlotId[]) {
    const ev = evidenceMap.get(reqSlot);
    if (!ev) {
      showAlert("必須の黒塗り証跡画像3点（MFA・バックアップ・端末保護）をすべて登録してください。");
      return;
    }
  }
  if (!turnstileToken) {
    showAlert("ロボット検証（「私はロボットではありません」）を完了してください。");
    return;
  }

  const btn = document.getElementById("btn-submit-case") as HTMLButtonElement | null;
  if (btn) btn.disabled = true;

  try {
    let user = auth.currentUser;
    if (!user) {
      user = await performGoogleSignIn();
      if (!user) return;
    }
    await recordConsentInVaultA(user);
    const idToken = await user.getIdToken();

    const blindCaseId = generateBlindCaseIdClient();
    const payloadObj = (loadedHandoff.payload ?? {}) as Record<string, unknown>;
    const comp = (payloadObj.company ?? {}) as Record<string, unknown>;
    const { kPickupB64Url, envelope } = await encryptIdentityWithWebCrypto(
      {
        org_name: String(comp.org_name ?? ""),
        corporate_number: String(comp.corporate_number ?? ""),
        hq_location: String(comp.hq_location ?? ""),
        representative_title: String(comp.representative_title ?? ""),
        representative_name: String(comp.representative_name ?? ""),
        scope_unit_label: String(comp.scope_unit_label ?? "a. 法人全体"),
        verified_email: String(user.email ?? ""),
        customAnswers: (payloadObj.customAnswers ?? {}) as Record<string, string>
      },
      blindCaseId
    );

    const res = await fetch("/api/v1/cases/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${idToken}` },
      body: JSON.stringify({
        turnstileToken,
        blindCaseId,
        clientWrappedIdentity: envelope,
        consents: { truthfulness: true, nonWarranty: true, asyncFreeTerms: true, statisticalTelemetry: true },
        handoff: loadedHandoff,
        evidences: Array.from(evidenceMap.values()).map((ev) => ({
          slot_id: ev.slot_id,
          jpeg_b64: ev.jpeg_b64,
          redaction_count: ev.redaction_count,
          user_confirmed_no_pii: ev.user_confirmed_no_pii
        }))
      })
    });

    const data = (await res.json()) as {
      ok?: boolean;
      message?: string;
      blindCaseId?: string;
      status?: string;
      expiresAt?: string;
      deterministicAudit?: { score: number; lane?: string; flags?: string[] };
    };

    if (!res.ok || !data.ok || !data.blindCaseId) {
      if (window.turnstile && turnstileWidgetId) {
        window.turnstile.reset(turnstileWidgetId);
        turnstileToken = "";
      }
      const flags = data.deterministicAudit?.flags?.length ? `（${data.deterministicAudit.flags.join(", ")}）` : "";
      showAlert((data.message ?? "提出に失敗しました。") + flags);
      return;
    }

    const pickupUrl = `${window.location.origin}/pickup#${data.blindCaseId}.${kPickupB64Url}`;
    lastReceiptUrl = pickupUrl;
    lastReceiptText = [
      "=== SCS評価ドットコム 専門家確認 受取控え ===",
      `匿名案件番号: ${data.blindCaseId}`,
      `専用受取URL: ${pickupUrl}`,
      `保管期限（UTC）: ${data.expiresAt ?? ""}`,
      `事前自動チェック: ${data.deterministicAudit?.score ?? 0} 点 / 100 点`,
      "",
      "※ URLの # 以降はサーバーに一切送信・保存されません。",
      "※ この受取控えを紛失すると再発行・受取ができません。"
    ].join("\n");

    const caseIdEl = document.getElementById("rcpt-case-id");
    const urlEl = document.getElementById("rcpt-url");
    const auditEl = document.getElementById("rcpt-audit-summary");
    const gotoEl = document.getElementById("btn-goto-pickup") as HTMLAnchorElement | null;
    if (caseIdEl) caseIdEl.textContent = data.blindCaseId;
    if (urlEl) urlEl.textContent = pickupUrl;
    if (auditEl) auditEl.textContent = `${data.deterministicAudit?.score ?? 0} / 100 点（${data.deterministicAudit?.lane ?? data.status ?? ""}）`;
    if (gotoEl) gotoEl.href = `/pickup#${data.blindCaseId}.${kPickupB64Url}`;

    switchView("view-complete");
    showAlert("提出を受け付けました。受取控えを必ずダウンロード・保存してください。", "ok");
  } catch {
    showAlert("提出処理中に通信エラーが発生しました。");
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function checkPickupStatus(caseIdRaw: string): Promise<void> {
  clearAlert();
  const caseId = caseIdRaw.trim();
  if (!/^CASE-[0-9A-HJKMNP-TV-Z]{16,32}$/.test(caseId)) {
    showAlert("案件番号の形式が正しくありません（例: CASE-XXXX...）。");
    return;
  }
  const resultBox = document.getElementById("pickup-result");
  const actionArea = document.getElementById("pickup-action-area");
  if (!resultBox || !actionArea) return;

  try {
    const res = await fetch(`/api/v1/pickup/${encodeURIComponent(caseId)}/status`);
    const data = (await res.json()) as {
      ok?: boolean;
      message?: string;
      caseInfo?: {
        blind_case_id: string;
        status: string;
        created_date_bucket: string;
        expires_at: string;
        evidence_count: number;
        deterministic_score: number;
        checks: Array<{ id: string; ok: boolean; detail: string }>;
        rejection_reasons?: string[];
      };
    };
    if (!res.ok || !data.ok || !data.caseInfo) {
      resultBox.classList.add("hidden");
      actionArea.classList.add("hidden");
      showAlert(data.message ?? "案件が見つかりませんでした。");
      return;
    }

    const statusLabels: Record<string, string> = {
      QUEUED_HUMAN: "登録セキスペ最終確認待ち（目安3〜7営業日）",
      QUEUED_AI: "一次確認処理待ち",
      AUTO_REJECTED: "自動事前チェック差戻し",
      REJECTED: "登録セキスペ差戻し（修正して再提出）",
      APPROVED_READY: "確認完了（受取準備OK・受取時にサーバーから削除）",
      PURGED: "受取完了・データ削除済"
    };

    const info = data.caseInfo;
    resultBox.textContent = "";
    const title = document.createElement("h3");
    title.textContent = `案件状況：${statusLabels[info.status] ?? info.status}`;
    const meta = document.createElement("p");
    meta.className = "helper";
    meta.textContent = `受付日: ${info.created_date_bucket} / 証跡枚数: ${info.evidence_count}枚 / 事前自動スコア: ${info.deterministic_score}点 / 保管期限: ${info.expires_at.slice(0, 10)}`;
    resultBox.append(title, meta);

    if (info.rejection_reasons?.length) {
      const rTitle = document.createElement("strong");
      rTitle.textContent = "差戻し理由：";
      const rList = document.createElement("ul");
      for (const reason of info.rejection_reasons) {
        const li = document.createElement("li");
        li.textContent = reason;
        rList.appendChild(li);
      }
      resultBox.append(rTitle, rList);
    }

    const list = document.createElement("ul");
    for (const c of info.checks) {
      const li = document.createElement("li");
      li.textContent = `${c.ok ? "✓" : "△"} ${c.detail}`;
      list.appendChild(li);
    }
    resultBox.appendChild(list);
    resultBox.classList.remove("hidden");

    actionArea.textContent = "";
    if (info.status === "APPROVED_READY") {
      mountPickupTurnstile();
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-primary btn-lg";
      btn.textContent = "署名済 SCS-410AP.xlsx ＆ 検証JSON を受け取る（即時物理削除）";
      btn.addEventListener("click", () => void redeemApprovedCase(caseId));
      actionArea.appendChild(btn);
      actionArea.classList.remove("hidden");
    } else if (info.status === "REJECTED" || info.status === "AUTO_REJECTED") {
      mountPickupTurnstile();
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-outline";
      btn.textContent = "差戻しを確認して法人ロックを解除（データ即時削除）";
      btn.addEventListener("click", () => void ackRejectedCase(caseId));
      actionArea.appendChild(btn);
      actionArea.classList.remove("hidden");
    } else {
      actionArea.classList.add("hidden");
    }
  } catch {
    showAlert("ステータス照会に失敗しました。");
  }
}

async function redeemApprovedCase(caseId: string): Promise<void> {
  if (!pickupKeyFromHash) {
    showAlert("受取URL（#CASE-XXXX.鍵）から開いてください。受取鍵がないため復号できません。");
    return;
  }
  if (!pickupTurnstileToken) {
    showAlert("ロボット検証を完了してください。");
    return;
  }
  try {
    const res = await fetch(`/api/v1/pickup/${encodeURIComponent(caseId)}/redeem`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ turnstileToken: pickupTurnstileToken, kPickupB64Url: pickupKeyFromHash })
    });
    const data = (await res.json()) as {
      ok?: boolean;
      message?: string;
      filename?: string;
      xlsxBase64?: string;
      attestation?: Record<string, unknown>;
    };
    if (!res.ok || !data.ok || !data.xlsxBase64) {
      if (window.turnstile && pickupTurnstileWidgetId) {
        window.turnstile.reset(pickupTurnstileWidgetId);
        pickupTurnstileToken = "";
      }
      showAlert(data.message ?? "受取処理に失敗しました。");
      return;
    }
    triggerDownload(
      base64ToBlob(data.xlsxBase64, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
      data.filename ?? "SCS-410AP_confirmed.xlsx"
    );
    if (data.attestation) {
      triggerDownload(
        new Blob([JSON.stringify(data.attestation, null, 2)], { type: "application/json" }),
        `${caseId}.scs-attestation.json`
      );
    }
    showAlert("確認済Excelと耐量子電子署名検証JSONをダウンロードし、サーバーから生データを完全削除しました。", "ok");
    document.getElementById("pickup-action-area")?.classList.add("hidden");
    document.getElementById("pickup-turnstile-wrap")?.classList.add("hidden");
  } catch {
    showAlert("受取通信中にエラーが発生しました。");
  }
}

async function ackRejectedCase(caseId: string): Promise<void> {
  if (!pickupKeyFromHash) {
    showAlert("受取URL（#CASE-XXXX.鍵）から開いてください。");
    return;
  }
  if (!pickupTurnstileToken) {
    showAlert("ロボット検証を完了してください。");
    return;
  }
  try {
    const res = await fetch(`/api/v1/pickup/${encodeURIComponent(caseId)}/ack-reject`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ turnstileToken: pickupTurnstileToken, kPickupB64Url: pickupKeyFromHash })
    });
    const data = (await res.json()) as { ok?: boolean; message?: string };
    if (!res.ok || !data.ok) {
      showAlert(data.message ?? "ロック解除に失敗しました。");
      return;
    }
    showAlert("サーバーデータを完全削除し、法人番号ロックを解除しました。修正後に再提出できます。", "ok");
    document.getElementById("pickup-action-area")?.classList.add("hidden");
    document.getElementById("pickup-turnstile-wrap")?.classList.add("hidden");
  } catch {
    showAlert("解除通信中にエラーが発生しました。");
  }
}

// ===== Reviewer 30-Second Blind Cockpit =====
async function initReviewerCockpit(): Promise<void> {
  const user = auth.currentUser;
  if (!user) return;
  try {
    const token = await user.getIdToken();
    const res = await fetch("/api/v1/reviewer/me", { headers: { Authorization: `Bearer ${token}` } });
    const data = (await res.json()) as { ok?: boolean; message?: string; reviewer?: { name: string; expertId: string } };
    if (!res.ok || !data.ok || !data.reviewer) {
      showAlert(data.message ?? "確認員権限がありません。");
      return;
    }
    document.getElementById("reviewer-signin-gate")?.classList.add("hidden");
    document.getElementById("reviewer-workspace")?.classList.remove("hidden");
    const badge = document.getElementById("reviewer-badge");
    if (badge) {
      badge.textContent = `${data.reviewer.name} / ${data.reviewer.expertId}`;
      badge.classList.remove("hidden");
    }
    await loadReviewerQueue();
  } catch {
    showAlert("確認員認証に失敗しました。");
  }
}

async function loadReviewerQueue(): Promise<void> {
  const user = auth.currentUser;
  if (!user) return;
  const token = await user.getIdToken();
  const res = await fetch("/api/v1/reviewer/cases", { headers: { Authorization: `Bearer ${token}` } });
  const data = (await res.json()) as { ok?: boolean; queue?: ReviewerQueueItem[] };
  reviewerQueue = data.queue ?? [];
  const cnt = document.getElementById("rev-queue-count");
  if (cnt) cnt.textContent = `確認待ち ${reviewerQueue.length} 件`;

  const list = document.getElementById("rev-queue-list");
  if (!list) return;
  list.textContent = "";
  if (reviewerQueue.length === 0) {
    const p = document.createElement("p");
    p.className = "helper small";
    p.style.padding = "12px";
    p.textContent = "現在確認待ちの案件はありません。";
    list.appendChild(p);
    const pane = document.getElementById("rev-detail-pane");
    if (pane) pane.textContent = "お疲れ様でした。キューは空です。";
    return;
  }
  for (const item of reviewerQueue) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "queue-item" + (item.blind_case_id === activeReviewerCaseId ? " active" : "");
    const lane = document.createElement("span");
    lane.className = `lane-chip ${item.lane}`;
    lane.textContent = item.lane === "FAST_TRACK" ? "FAST_TRACK (約1分)" : "FOCUSED (約2分)";
    const cid = document.createElement("strong");
    cid.style.fontSize = "12px";
    cid.textContent = item.blind_case_id;
    const sub = document.createElement("span");
    sub.className = "helper small";
    sub.textContent = `${item.created_date_bucket} / ${item.deterministic_score}点 / 画像${item.evidence_count}枚`;
    btn.append(lane, cid, sub);
    btn.addEventListener("click", () => void openReviewerCase(item.blind_case_id));
    list.appendChild(btn);
  }
  if (!activeReviewerCaseId || !reviewerQueue.some((q) => q.blind_case_id === activeReviewerCaseId)) {
    void openReviewerCase(reviewerQueue[0].blind_case_id);
  }
}

async function openReviewerCase(blindCaseId: string): Promise<void> {
  const user = auth.currentUser;
  if (!user) return;
  activeReviewerCaseId = blindCaseId;
  const token = await user.getIdToken();
  const res = await fetch(`/api/v1/reviewer/cases/${encodeURIComponent(blindCaseId)}`, {
    headers: { Authorization: `Bearer ${token}` }
  });
  const data = (await res.json()) as {
    ok?: boolean;
    detail?: {
      record: {
        blind_case_id: string;
        scrubbed_payload: {
          scopeDiagramSvgScrubbed: string;
          customAnswersScrubbed: Record<string, string>;
        };
        deterministic_audit: { score: number; lane: string; summaryLines?: string[]; flags: string[] };
      };
      evidences: Array<{ slot_id: string; jpeg_b64: string; byte_length: number; redaction_count: number }>;
    };
  };
  const pane = document.getElementById("rev-detail-pane");
  if (!pane || !data.ok || !data.detail) return;
  pane.textContent = "";

  const rec = data.detail.record;
  const head = document.createElement("h3");
  head.textContent = `${rec.blind_case_id}（スコア: ${rec.deterministic_audit.score}点 / ${rec.deterministic_audit.lane}）`;
  pane.appendChild(head);

  const ul = document.createElement("ul");
  for (const line of rec.deterministic_audit.summaryLines ?? []) {
    const li = document.createElement("li");
    li.textContent = line;
    ul.appendChild(li);
  }
  pane.appendChild(ul);

  const evGrid = document.createElement("div");
  evGrid.className = "rev-ev-grid";
  for (const ev of data.detail.evidences) {
    const card = document.createElement("div");
    const lbl = document.createElement("div");
    lbl.className = "summary-label";
    lbl.textContent = `${ev.slot_id}（黒塗り${ev.redaction_count}箇所 / ${Math.round(ev.byte_length / 1024)}KB）`;
    const img = document.createElement("img");
    img.className = "rev-ev-img";
    img.src = `data:image/jpeg;base64,${ev.jpeg_b64}`;
    img.alt = ev.slot_id;
    card.append(lbl, img);
    evGrid.appendChild(card);
  }
  pane.appendChild(evGrid);

  const svg = document.createElement("img");
  svg.className = "svg-preview";
  svg.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(rec.scrubbed_payload.scopeDiagramSvgScrubbed);
  svg.alt = "匿名構成図";
  pane.appendChild(svg);

  const presetWrap = document.createElement("div");
  presetWrap.className = "reject-presets";
  for (const p of rejectionPresets) {
    const lbl = document.createElement("label");
    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.dataset.rejectCode = p.code;
    lbl.append(chk, document.createTextNode(" " + p.label));
    presetWrap.appendChild(lbl);
  }
  pane.appendChild(presetWrap);

  const actions = document.createElement("div");
  actions.className = "btn-row";
  const btnApprove = document.createElement("button");
  btnApprove.type = "button";
  btnApprove.id = "btn-rev-approve";
  btnApprove.className = "btn btn-primary";
  btnApprove.textContent = "承認・耐量子署名する (A)";
  btnApprove.addEventListener("click", () => void submitReviewerDecision(blindCaseId, "APPROVE"));

  const btnReject = document.createElement("button");
  btnReject.type = "button";
  btnReject.id = "btn-rev-reject";
  btnReject.className = "btn btn-danger";
  btnReject.textContent = "選択理由で差戻し＋画像即削除 (R)";
  btnReject.addEventListener("click", () => void submitReviewerDecision(blindCaseId, "REJECT"));

  actions.append(btnApprove, btnReject);
  pane.appendChild(actions);
}

async function submitReviewerDecision(blindCaseId: string, decision: "APPROVE" | "REJECT"): Promise<void> {
  const user = auth.currentUser;
  if (!user) return;
  const token = await user.getIdToken();
  const checkedCodes = Array.from(document.querySelectorAll<HTMLInputElement>("[data-reject-code]:checked"))
    .map((el) => el.dataset.rejectCode ?? "")
    .filter(Boolean);

  const res = await fetch(`/api/v1/reviewer/cases/${encodeURIComponent(blindCaseId)}/decide`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify({ decision, rejectionCodes: checkedCodes })
  });
  const data = (await res.json()) as { ok?: boolean; message?: string };
  if (!res.ok || !data.ok) {
    showAlert(data.message ?? "判定の保存に失敗しました。");
    return;
  }
  showAlert(decision === "APPROVE" ? "承認・ハイブリッド耐量子署名を記録しました。" : "差戻しを確定し証跡画像を即時削除しました。", "ok");
  activeReviewerCaseId = "";
  await loadReviewerQueue();
}

// ===== Public Signature Verifier =====
async function runPublicVerify(): Promise<void> {
  clearAlert();
  const input = document.getElementById("verify-json-input") as HTMLTextAreaElement | null;
  const out = document.getElementById("verify-result");
  if (!input || !out) return;
  let parsed: unknown;
  try {
    parsed = JSON.parse(input.value);
  } catch {
    showAlert("JSONの形式が正しくありません。");
    return;
  }
  const res = await fetch("/api/v1/crypto/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ attestation: parsed })
  });
  const data = (await res.json()) as {
    ok?: boolean;
    verification?: {
      valid: boolean;
      ed25519Valid: boolean;
      mlDsa65Valid: boolean;
      manifestSha256Matches: boolean;
      algorithm: string;
      keyId: string;
    };
    manifest?: { blindCaseId?: string; confirmedDate?: string; reviewerName?: string; reviewerExpertId?: string; sheetsSha256?: string };
  };
  if (!res.ok || !data.verification) {
    showAlert("署名検証APIの呼び出しに失敗しました。");
    return;
  }
  const v = data.verification;
  out.textContent = "";
  const title = document.createElement("h3");
  title.textContent = v.valid ? "✅ 耐量子ハイブリッド二重署名：有効（改ざんなし）" : "❌ 検証失敗：改ざんまたは鍵不一致";
  const grid = document.createElement("div");
  grid.className = "verify-grid";
  for (const [k, val] of [
    ["Ed25519 署名", v.ed25519Valid ? "✓ 有効" : "✗ 無効"],
    ["ML-DSA-65 (FIPS 204)", v.mlDsa65Valid ? "✓ 有効" : "✗ 無効"],
    ["Manifest SHA-256", v.manifestSha256Matches ? "✓ 一致" : "✗ 不一致"],
    ["公開鍵ID", v.keyId || "-"]
  ]) {
    const b = document.createElement("div");
    b.className = "summary-item";
    b.innerHTML = `<div class="summary-label"></div><div class="summary-value"></div>`;
    b.children[0].textContent = k;
    b.children[1].textContent = val;
    grid.appendChild(b);
  }
  out.append(title, grid);
  if (data.manifest) {
    const p = document.createElement("p");
    p.className = "helper small";
    p.textContent = `案件ID: ${data.manifest.blindCaseId ?? ""} / 確認日: ${data.manifest.confirmedDate ?? ""} / 確認者: ${data.manifest.reviewerName ?? ""}（${data.manifest.reviewerExpertId ?? ""}）`;
    out.appendChild(p);
  }
  out.classList.remove("hidden");
}

function initRouteFromLocation(): void {
  const path = window.location.pathname;
  const hash = window.location.hash.replace(/^#/, "");
  if (path === "/pickup") {
    switchView("view-pickup");
    if (hash) {
      const [caseId, keyPart] = hash.split(".");
      const input = document.getElementById("pickup-case-input") as HTMLInputElement | null;
      if (input && caseId) input.value = caseId;
      if (keyPart) {
        pickupKeyFromHash = keyPart;
        const ks = document.getElementById("pickup-key-status");
        if (ks) ks.textContent = "✓ URLフラグメントから受取鍵を読み込みました（この鍵はサーバーへ送信されていません）。";
      }
      if (caseId) void checkPickupStatus(caseId);
    }
  } else if (path === "/reviewer") {
    switchView("view-reviewer");
    if (auth.currentUser) void initReviewerCockpit();
  } else if (path === "/verify") {
    switchView("view-verify");
  } else {
    switchView(loadedHandoff ? "view-apply" : "view-gate");
  }
}

function bindEvents(): void {
  document.getElementById("btn-header-signin")?.addEventListener("click", () => void performGoogleSignIn());
  document.getElementById("btn-reviewer-signin")?.addEventListener("click", () => void performGoogleSignIn());
  document.getElementById("btn-header-signout")?.addEventListener("click", () => void signOut(auth));

  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("handoff-file-input") as HTMLInputElement | null;
  document.getElementById("btn-select-handoff")?.addEventListener("click", (e) => { e.stopPropagation(); fileInput?.click(); });
  dropzone?.addEventListener("click", () => fileInput?.click());
  dropzone?.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("dragover"); });
  dropzone?.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone?.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    const file = e.dataTransfer?.files?.[0];
    if (file) void handleHandoffFile(file);
  });
  fileInput?.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    if (file) void handleHandoffFile(file);
    fileInput.value = "";
  });

  document.getElementById("btn-reset-handoff")?.addEventListener("click", () => {
    loadedHandoff = null;
    preflightData = null;
    evidenceMap.clear();
    switchView("view-gate");
  });

  document.getElementById("btn-submit-case")?.addEventListener("click", () => void handleSubmitCase());
  document.getElementById("btn-download-receipt")?.addEventListener("click", () => {
    if (lastReceiptText) triggerDownload(new Blob([lastReceiptText], { type: "text/plain;charset=utf-8" }), "SCS_受取控え.txt");
  });
  document.getElementById("btn-copy-receipt-url")?.addEventListener("click", async () => {
    if (!lastReceiptUrl) return;
    await navigator.clipboard.writeText(lastReceiptUrl);
    showAlert("受取URLをクリップボードにコピーしました。", "ok");
  });

  document.getElementById("btn-check-status")?.addEventListener("click", () => {
    const input = document.getElementById("pickup-case-input") as HTMLInputElement | null;
    if (input) void checkPickupStatus(input.value);
  });

  document.getElementById("btn-rev-refresh")?.addEventListener("click", () => void loadReviewerQueue());

  const vInput = document.getElementById("verify-file-input") as HTMLInputElement | null;
  document.getElementById("btn-verify-file")?.addEventListener("click", () => vInput?.click());
  vInput?.addEventListener("change", async () => {
    const f = vInput.files?.[0];
    if (!f) return;
    const area = document.getElementById("verify-json-input") as HTMLTextAreaElement | null;
    if (area) area.value = await f.text();
    vInput.value = "";
  });
  document.getElementById("btn-run-verify")?.addEventListener("click", () => void runPublicVerify());

  // Reviewer keyboard shortcuts (A: approve, R: reject, J/K: next/prev)
  document.addEventListener("keydown", (e) => {
    if (window.location.pathname !== "/reviewer" || !activeReviewerCaseId) return;
    const tag = (e.target as HTMLElement)?.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA") return;
    const key = e.key.toLowerCase();
    if (key === "a") void submitReviewerDecision(activeReviewerCaseId, "APPROVE");
    else if (key === "r") void submitReviewerDecision(activeReviewerCaseId, "REJECT");
    else if (key === "j" || key === "k") {
      const idx = reviewerQueue.findIndex((q) => q.blind_case_id === activeReviewerCaseId);
      if (idx === -1) return;
      const nextIdx = key === "j" ? Math.min(reviewerQueue.length - 1, idx + 1) : Math.max(0, idx - 1);
      if (nextIdx !== idx) void openReviewerCase(reviewerQueue[nextIdx].blind_case_id);
    }
  });

  bindRedactionCanvasEvents();
}

onAuthStateChanged(auth, (user) => updateAuthUI(user));
void loadPublicConfig();
bindEvents();
initRouteFromLocation();

import fs from "node:fs";
import http, { IncomingMessage, ServerResponse } from "node:http";
import path from "node:path";
import { getApps, initializeApp as initAdminApp } from "firebase-admin/app";
import { getAuth as getAdminAuth } from "firebase-admin/auth";
import { logSafeEvent } from "./domain/logger";
import { TURNSTILE_TEST_SECRET_KEY, TURNSTILE_TEST_SITE_KEY } from "./domain/turnstile";
import { FirestoreVaultARepo, FirestoreVaultBRepo, FirestoreVaultCRepo } from "./repositories/firestoreSplit";
import { AppDependencies, createApiHandler } from "./routes/api";

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".ico": "image/x-icon"
};

const CSP_HEADER = [
  "default-src 'none'",
  "script-src 'self' https://challenges.cloudflare.com https://apis.google.com https://www.gstatic.com",
  "frame-src 'self' https://challenges.cloudflare.com https://*.firebaseapp.com https://accounts.google.com https://apis.google.com",
  "connect-src 'self' https://challenges.cloudflare.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://firestore.googleapis.com https://*.googleapis.com https://*.firebaseio.com",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' blob: data:",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'"
].join("; ");

const SPA_ROUTES = new Set(["/", "/apply", "/pickup", "/reviewer", "/verify"]);

export function applySecurityHeaders(res: ServerResponse): void {
  res.setHeader("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("Content-Security-Policy", CSP_HEADER);
}

export function createAppServer(deps: AppDependencies, publicDir: string): http.Server {
  const handleApi = createApiHandler(deps);
  const resolvedPublic = path.resolve(publicDir);

  return http.createServer(async (req: IncomingMessage, res: ServerResponse) => {
    applySecurityHeaders(res);
    const urlObj = new URL(req.url ?? "/", "http://localhost");
    const pathname = decodeURIComponent(urlObj.pathname);

    const handled = await handleApi(req, res, pathname);
    if (handled) return;

    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Method Not Allowed");
      return;
    }

    const relPath = SPA_ROUTES.has(pathname) ? "index.html" : pathname.replace(/^\/+/, "");
    const targetPath = path.resolve(resolvedPublic, relPath);
    if (!targetPath.startsWith(resolvedPublic + path.sep) && targetPath !== resolvedPublic) {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Forbidden");
      return;
    }

    if (!fs.existsSync(targetPath) || fs.statSync(targetPath).isDirectory()) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }

    const ext = path.extname(targetPath).toLowerCase();
    const contentType = MIME_TYPES[ext] ?? "application/octet-stream";
    res.writeHead(200, {
      "Content-Type": contentType,
      "Cache-Control": ext === ".html" ? "no-cache" : "public, max-age=300"
    });
    if (req.method === "HEAD") {
      res.end();
      return;
    }
    fs.createReadStream(targetPath).pipe(res);
  });
}

function loadFirebaseConfig(): Record<string, unknown> {
  const candidates = [
    path.resolve(process.cwd(), "firebase-applet-config.json"),
    path.resolve(__dirname, "../../firebase-applet-config.json"),
    path.resolve(__dirname, "../../../firebase-applet-config.json")
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) {
      return JSON.parse(fs.readFileSync(p, "utf8")) as Record<string, unknown>;
    }
  }
  throw new Error("firebase-applet-config.json not found.");
}

function resolvePublicDir(): string {
  const candidates = [
    path.resolve(process.cwd(), "public"),
    path.resolve(__dirname, "../../public"),
    path.resolve(__dirname, "../../../public")
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return path.resolve(process.cwd(), "public");
}

function start(): void {
  const firebaseConfig = loadFirebaseConfig();
  const projectId = String(firebaseConfig.projectId ?? "");
  const adminApp = getApps().length > 0 ? getApps()[0] : initAdminApp({ projectId });
  const adminAuth = getAdminAuth(adminApp);

  const vaultA = new FirestoreVaultARepo(adminApp, String(firebaseConfig.firestoreDatabaseId ?? "scs-vault-a-identity"));
  const vaultB = new FirestoreVaultBRepo(adminApp, "scs-vault-b-blind");
  const vaultC = new FirestoreVaultCRepo(adminApp, "scs-vault-c-telemetry");

  const customSiteKey = process.env.TURNSTILE_SITE_KEY?.trim();
  const customSecretKey = process.env.TURNSTILE_SECRET_KEY?.trim();
  const useProdTurnstile = Boolean(customSiteKey && customSecretKey);

  const server = createAppServer(
    {
      identityRepo: vaultA,
      blindRepo: vaultB,
      telemetryRepo: vaultC,
      turnstileStore: vaultB,
      turnstileSiteKey: useProdTurnstile ? String(customSiteKey) : TURNSTILE_TEST_SITE_KEY,
      turnstileSecretKey: useProdTurnstile ? String(customSecretKey) : TURNSTILE_TEST_SECRET_KEY,
      turnstileIsTestKey: !useProdTurnstile,
      verifyIdToken: async (idToken: string) => {
        const decoded = await adminAuth.verifyIdToken(idToken, true);
        return {
          uid: decoded.uid,
          email: decoded.email ?? "",
          emailVerified: decoded.email_verified === true
        };
      },
      publicFirebaseConfig: firebaseConfig
    },
    resolvePublicDir()
  );

  const port = Number(process.env.PORT ?? 8080);
  const host = process.env.K_SERVICE ? "0.0.0.0" : "127.0.0.1";
  server.listen(port, host, () => {
    logSafeEvent({ event: "server_started", mode: "v2.1_3tier_pqc" });
    process.stdout.write(`Listening on http://localhost:${port}\n`);
  });
}

if (require.main === module) {
  start();
}

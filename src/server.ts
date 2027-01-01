import fs from "node:fs";
import http, { IncomingMessage, ServerResponse } from "node:http";
import path from "node:path";
import { getApps, initializeApp as initAdminApp } from "firebase-admin/app";
import { logSafeEvent } from "./domain/logger";
import { FirestoreVaultCRepo, VAULT_C_DB_ID } from "./repositories/firestoreVaultC";
import { ApiDependencies, createApiHandler } from "./routes/api";

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".ico": "image/x-icon"
};

const CSP_HEADER = [
  "default-src 'none'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  "base-uri 'none'"
].join("; ");

export function applySecurityHeaders(res: ServerResponse): void {
  res.setHeader("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("Content-Security-Policy", CSP_HEADER);
}

export function createAppServer(deps: ApiDependencies, publicDir: string): http.Server {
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

    const relPath = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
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
    res.writeHead(200, {
      "Content-Type": MIME_TYPES[ext] ?? "application/octet-stream",
      "Cache-Control": "no-cache"
    });
    if (req.method === "HEAD") {
      res.end();
      return;
    }
    fs.createReadStream(targetPath).pipe(res);
  });
}

function loadProjectId(): string {
  const candidates = [
    path.resolve(process.cwd(), "firebase-applet-config.json"),
    path.resolve(__dirname, "../../firebase-applet-config.json"),
    path.resolve(__dirname, "../../../firebase-applet-config.json")
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) {
      const cfg = JSON.parse(fs.readFileSync(p, "utf8")) as { projectId?: string };
      if (cfg.projectId) return cfg.projectId;
    }
  }
  return process.env.GOOGLE_CLOUD_PROJECT ?? "";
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
  const projectId = loadProjectId();
  const adminApp = getApps().length > 0 ? getApps()[0] : initAdminApp({ projectId });
  const vaultC = new FirestoreVaultCRepo(adminApp, VAULT_C_DB_ID);

  const server = createAppServer({ repo: vaultC }, resolvePublicDir());
  const port = Number(process.env.PORT ?? 8080);
  const host = process.env.K_SERVICE ? "0.0.0.0" : "127.0.0.1";
  server.listen(port, host, () => {
    logSafeEvent({ event: "server_started" });
    process.stdout.write(`Listening on http://localhost:${port}\n`);
  });
}

if (require.main === module) {
  start();
}

import crypto from "node:crypto";
import path from "node:path";

interface MlDsa65Module {
  ml_dsa65: {
    keygen: (seed?: Uint8Array) => { publicKey: Uint8Array; secretKey: Uint8Array };
    sign: (message: Uint8Array, secretKey: Uint8Array) => Uint8Array;
    verify: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => boolean;
  };
}

let cachedMlDsa: MlDsa65Module["ml_dsa65"] | null = null;

function getMlDsa65(): MlDsa65Module["ml_dsa65"] {
  if (cachedMlDsa) return cachedMlDsa;
  const candidates = [
    path.resolve(process.cwd(), "dist/vendor/ml-dsa.cjs"),
    path.resolve(__dirname, "../../vendor/ml-dsa.cjs"),
    path.resolve(__dirname, "../../../dist/vendor/ml-dsa.cjs")
  ];
  for (const p of candidates) {
    try {
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      const mod = require(p) as MlDsa65Module;
      if (mod && mod.ml_dsa65) {
        cachedMlDsa = mod.ml_dsa65;
        return cachedMlDsa;
      }
    } catch {
      // Try next candidate
    }
  }
  throw new Error("Bundled ML-DSA-65 vendor module (dist/vendor/ml-dsa.cjs) not found.");
}

export const HYBRID_SIGNATURE_ALGORITHM = "HYBRID-ED25519-ML-DSA-65" as const;

export interface HybridSigningKeyPair {
  keyId: string;
  algorithm: typeof HYBRID_SIGNATURE_ALGORITHM;
  createdAt: string;
  ed25519PrivatePem: string;
  ed25519PublicPem: string;
  mlDsa65SecretKeyB64: string;
  mlDsa65PublicKeyB64: string;
}

export interface HybridPublicKeyBundle {
  keyId: string;
  algorithm: typeof HYBRID_SIGNATURE_ALGORITHM;
  createdAt: string;
  ed25519PublicPem: string;
  mlDsa65PublicKeyB64: string;
}

export interface HybridSignatureEnvelope {
  algorithm: typeof HYBRID_SIGNATURE_ALGORITHM;
  keyId: string;
  signedAt: string;
  manifestSha256: string;
  ed25519SigB64: string;
  mlDsa65SigB64: string;
}

export interface HybridSignedManifest<T = Record<string, unknown>> {
  manifest: T;
  signature: HybridSignatureEnvelope;
}

export interface HybridVerifyResult {
  valid: boolean;
  ed25519Valid: boolean;
  mlDsa65Valid: boolean;
  manifestSha256Matches: boolean;
  algorithm: string;
  keyId: string;
  reason?: string;
}

export function canonicalJsonStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJsonStringify(item)).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJsonStringify(obj[k])).join(",") + "}";
}

export function toPublicKeyBundle(kp: HybridSigningKeyPair): HybridPublicKeyBundle {
  return {
    keyId: kp.keyId,
    algorithm: kp.algorithm,
    createdAt: kp.createdAt,
    ed25519PublicPem: kp.ed25519PublicPem,
    mlDsa65PublicKeyB64: kp.mlDsa65PublicKeyB64
  };
}

export function generateHybridSigningKeyPair(): HybridSigningKeyPair {
  const ed = crypto.generateKeyPairSync("ed25519");
  const edPrivPem = ed.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const edPubPem = ed.publicKey.export({ type: "spki", format: "pem" }).toString();

  const seed = crypto.randomBytes(32);
  const mlKp = getMlDsa65().keygen(new Uint8Array(seed));
  const edPubHash = crypto.createHash("sha256").update(edPubPem).update(mlKp.publicKey).digest("hex").slice(0, 12);

  return {
    keyId: `scs-pqc-${edPubHash}`,
    algorithm: HYBRID_SIGNATURE_ALGORITHM,
    createdAt: new Date().toISOString(),
    ed25519PrivatePem: edPrivPem,
    ed25519PublicPem: edPubPem,
    mlDsa65SecretKeyB64: Buffer.from(mlKp.secretKey).toString("base64"),
    mlDsa65PublicKeyB64: Buffer.from(mlKp.publicKey).toString("base64")
  };
}

export function signCanonicalManifest<T extends Record<string, unknown>>(
  manifest: T,
  keys: HybridSigningKeyPair
): HybridSignedManifest<T> {
  const canonicalBytes = Buffer.from(canonicalJsonStringify(manifest), "utf8");
  const manifestSha256 = crypto.createHash("sha256").update(canonicalBytes).digest("hex");

  const edSig = crypto.sign(null, canonicalBytes, keys.ed25519PrivatePem);
  const mlSk = new Uint8Array(Buffer.from(keys.mlDsa65SecretKeyB64, "base64"));
  const mlSig = getMlDsa65().sign(new Uint8Array(canonicalBytes), mlSk);

  return {
    manifest,
    signature: {
      algorithm: HYBRID_SIGNATURE_ALGORITHM,
      keyId: keys.keyId,
      signedAt: new Date().toISOString(),
      manifestSha256,
      ed25519SigB64: edSig.toString("base64"),
      mlDsa65SigB64: Buffer.from(mlSig).toString("base64")
    }
  };
}

export function verifyHybridAttestation(
  signed: HybridSignedManifest<Record<string, unknown>>,
  pubKey: HybridPublicKeyBundle
): HybridVerifyResult {
  const baseAlg = String(signed?.signature?.algorithm ?? "");
  const keyId = String(signed?.signature?.keyId ?? "");
  if (!signed || !signed.manifest || !signed.signature) {
    return {
      valid: false,
      ed25519Valid: false,
      mlDsa65Valid: false,
      manifestSha256Matches: false,
      algorithm: baseAlg,
      keyId,
      reason: "INVALID_STRUCTURE"
    };
  }
  if (baseAlg !== HYBRID_SIGNATURE_ALGORITHM) {
    return {
      valid: false,
      ed25519Valid: false,
      mlDsa65Valid: false,
      manifestSha256Matches: false,
      algorithm: baseAlg,
      keyId,
      reason: "UNSUPPORTED_ALGORITHM"
    };
  }
  if (keyId !== pubKey.keyId) {
    return {
      valid: false,
      ed25519Valid: false,
      mlDsa65Valid: false,
      manifestSha256Matches: false,
      algorithm: baseAlg,
      keyId,
      reason: "KEY_ID_MISMATCH"
    };
  }

  const canonicalBytes = Buffer.from(canonicalJsonStringify(signed.manifest), "utf8");
  const actualHash = crypto.createHash("sha256").update(canonicalBytes).digest("hex");
  const declaredHash = String(signed.signature.manifestSha256 ?? "");
  const manifestSha256Matches =
    /^[0-9a-f]{64}$/.test(declaredHash) &&
    crypto.timingSafeEqual(Buffer.from(actualHash, "hex"), Buffer.from(declaredHash, "hex"));

  let ed25519Valid = false;
  try {
    const edSig = Buffer.from(signed.signature.ed25519SigB64, "base64");
    ed25519Valid = edSig.length === 64 && crypto.verify(null, canonicalBytes, pubKey.ed25519PublicPem, edSig);
  } catch {
    ed25519Valid = false;
  }

  let mlDsa65Valid = false;
  try {
    const mlSig = new Uint8Array(Buffer.from(signed.signature.mlDsa65SigB64, "base64"));
    const mlPk = new Uint8Array(Buffer.from(pubKey.mlDsa65PublicKeyB64, "base64"));
    mlDsa65Valid = mlSig.length === 3309 && mlPk.length === 1952 && getMlDsa65().verify(mlSig, new Uint8Array(canonicalBytes), mlPk);
  } catch {
    mlDsa65Valid = false;
  }

  const valid = manifestSha256Matches && ed25519Valid && mlDsa65Valid;
  return {
    valid,
    ed25519Valid,
    mlDsa65Valid,
    manifestSha256Matches,
    algorithm: baseAlg,
    keyId,
    ...(valid ? {} : { reason: "SIGNATURE_VERIFICATION_FAILED" })
  };
}

import crypto from "node:crypto";
import { DomainHttpError } from "./handoffValidator";

export const JPEG_MAX_BYTES = 180 * 1024;
export const JPEG_MAX_DIMENSION = 1600;

export interface SanitizedJpegResult {
  buffer: Buffer;
  base64: string;
  byteLength: number;
  width: number;
  height: number;
  sha256: string;
  strippedSegments: number;
}

/**
 * Pass 5 JPEG binary sanitizer:
 * - Strictly enforces SOI FF D8 FF magic bytes (rejects PNG/SVG/GIF/PDF/HTML).
 * - Strips APP1 (EXIF/XMP/GPS), APP2..APP15, and COM segments byte-by-byte.
 * - Drops any trailing bytes after EOI (FF D9).
 * - Enforces <= 180KB and <= 1600x1600 dimensions via SOF header parsing.
 */
export function sanitizeJpegBuffer(rawBuffer: Buffer): SanitizedJpegResult {
  if (!Buffer.isBuffer(rawBuffer) || rawBuffer.length < 4) {
    throw new DomainHttpError(400, "INVALID_IMAGE", "画像データが不正です。");
  }
  if (rawBuffer.length > JPEG_MAX_BYTES) {
    throw new DomainHttpError(400, "IMAGE_TOO_LARGE", "黒塗り証跡画像は1枚あたり180KB以下にしてください。");
  }
  // Reject non-JPEG (PNG/SVG/GIF/PDF/etc.) by magic bytes
  if (rawBuffer[0] !== 0xff || rawBuffer[1] !== 0xd8 || rawBuffer[2] !== 0xff) {
    throw new DomainHttpError(400, "UNSUPPORTED_IMAGE_FORMAT", "JPEG形式の画像のみ受け付けます（PNG/SVG/PDF等は不可）。");
  }

  const outChunks: Buffer[] = [Buffer.from([0xff, 0xd8])];
  let offset = 2;
  let width = 0;
  let height = 0;
  let strippedSegments = 0;
  let sawSos = false;

  while (offset < rawBuffer.length) {
    if (rawBuffer[offset] !== 0xff) {
      throw new DomainHttpError(400, "MALFORMED_JPEG", "JPEGマーカー構造が不正です。");
    }
    while (offset < rawBuffer.length && rawBuffer[offset] === 0xff) {
      offset += 1;
    }
    if (offset >= rawBuffer.length) break;

    const marker = rawBuffer[offset];
    offset += 1;

    // EOI
    if (marker === 0xd9) {
      outChunks.push(Buffer.from([0xff, 0xd9]));
      break;
    }
    // Standalone markers without length
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      outChunks.push(Buffer.from([0xff, marker]));
      continue;
    }
    // SOS: copy entropy-coded scan until EOI (drop anything trailing EOI)
    if (marker === 0xda) {
      sawSos = true;
      if (offset + 2 > rawBuffer.length) {
        throw new DomainHttpError(400, "MALFORMED_JPEG", "JPEGヘッダーが破損しています。");
      }
      const sosSegLen = rawBuffer.readUInt16BE(offset);
      if (sosSegLen < 2 || offset + sosSegLen > rawBuffer.length) {
        throw new DomainHttpError(400, "MALFORMED_JPEG", "JPEGのSOS長が不正です。");
      }
      // Find EOI marker in remaining bytes (scan forward from end of SOS header)
      let eoiPos = -1;
      for (let i = rawBuffer.length - 2; i >= offset + sosSegLen; i--) {
        if (rawBuffer[i] === 0xff && rawBuffer[i + 1] === 0xd9) {
          eoiPos = i + 2;
          break;
        }
      }
      if (eoiPos === -1) {
        outChunks.push(Buffer.from([0xff, marker]));
        outChunks.push(rawBuffer.subarray(offset));
        outChunks.push(Buffer.from([0xff, 0xd9]));
      } else {
        outChunks.push(Buffer.from([0xff, marker]));
        outChunks.push(rawBuffer.subarray(offset, eoiPos));
      }
      break;
    }

    if (offset + 2 > rawBuffer.length) {
      throw new DomainHttpError(400, "MALFORMED_JPEG", "JPEGセグメント長が欠損しています。");
    }
    const segLen = rawBuffer.readUInt16BE(offset);
    if (segLen < 2 || offset + segLen > rawBuffer.length) {
      throw new DomainHttpError(400, "MALFORMED_JPEG", "JPEGセグメント長が不正です。");
    }

    // Parse SOF0..SOF3 for dimensions
    if (marker === 0xc0 || marker === 0xc1 || marker === 0xc2 || marker === 0xc3) {
      if (segLen >= 7) {
        height = rawBuffer.readUInt16BE(offset + 3);
        width = rawBuffer.readUInt16BE(offset + 5);
      }
    }

    // Strip APP1 (EXIF/XMP/GPS), APP2..APP15, and COM (comment)
    const shouldStrip = (marker >= 0xe1 && marker <= 0xef) || marker === 0xfe;
    if (shouldStrip) {
      strippedSegments += 1;
      offset += segLen;
      continue;
    }

    outChunks.push(Buffer.from([0xff, marker]));
    outChunks.push(rawBuffer.subarray(offset, offset + segLen));
    offset += segLen;
  }

  if (!sawSos) {
    throw new DomainHttpError(400, "MALFORMED_JPEG", "有効なJPEG画像データが見つかりません。");
  }
  if (width > 0 && height > 0) {
    if (width > JPEG_MAX_DIMENSION || height > JPEG_MAX_DIMENSION) {
      throw new DomainHttpError(400, "IMAGE_DIMENSION_EXCEEDED", "画像サイズは1600×1600px以下にしてください。");
    }
  }

  const sanitized = Buffer.concat(outChunks);
  if (sanitized.length > JPEG_MAX_BYTES) {
    throw new DomainHttpError(400, "IMAGE_TOO_LARGE", "サニタイズ後画像が180KBを超えています。");
  }
  return {
    buffer: sanitized,
    base64: sanitized.toString("base64"),
    byteLength: sanitized.length,
    width,
    height,
    sha256: crypto.createHash("sha256").update(sanitized).digest("hex"),
    strippedSegments
  };
}

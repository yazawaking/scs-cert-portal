export class DomainHttpError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

export function parseSafeJsonObject(rawText: string, maxBytes: number): Record<string, unknown> {
  if (typeof rawText !== "string") {
    throw new DomainHttpError(400, "INVALID_JSON", "JSON形式が不正です。");
  }
  if (Buffer.byteLength(rawText, "utf8") > maxBytes) {
    throw new DomainHttpError(413, "PAYLOAD_TOO_LARGE", "リクエストサイズが上限を超えています。");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText, (key, value) => {
      if (key === "__proto__" || key === "constructor" || key === "prototype") {
        throw new DomainHttpError(400, "PROTOTYPE_POLLUTION_BLOCKED", "不正なプロパティ名が含まれています。");
      }
      return value;
    });
  } catch (err) {
    if (err instanceof DomainHttpError) throw err;
    throw new DomainHttpError(400, "INVALID_JSON", "JSONの解析に失敗しました。");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new DomainHttpError(400, "INVALID_JSON_OBJECT", "ルート要素はJSONオブジェクトである必要があります。");
  }
  return parsed as Record<string, unknown>;
}

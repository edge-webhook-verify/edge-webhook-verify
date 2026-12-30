export type RawBody = string | Uint8Array | ArrayBuffer;

export type VerifyFailureReason =
  | "missing_header"
  | "malformed_header"
  | "invalid_timestamp"
  | "timestamp_expired"
  | "invalid_key"
  | "signature_mismatch";

export type VerifyResult =
  | { ok: true }
  | { ok: false; reason: VerifyFailureReason };

export interface TimestampOptions {
  /** Allowed clock skew / replay window in seconds. Defaults to 300 (5 minutes). Set to 0 to disable. */
  toleranceSeconds?: number;
  /** Override current time in Unix seconds (useful for deterministic testing). */
  nowSeconds?: number;
}

const encoder = new TextEncoder();

/** Convert a string, Uint8Array, or ArrayBuffer into a clean Uint8Array backed by ArrayBuffer. */
export function toBytes(input: RawBody): Uint8Array<ArrayBuffer> {
  if (typeof input === "string") {
    return encoder.encode(input);
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  const copy = new Uint8Array(input.byteLength);
  copy.set(input);
  return copy;
}

/** Concatenate multiple byte arrays without altering encoding. */
export function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const part of parts) total += part.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

/** Strictly decode a hex string into bytes. Returns null on invalid characters or odd length. */
export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> | null {
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/** Encode bytes as lowercase hex. */
export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

/** Constant-time byte array comparison to prevent timing side-channel attacks. */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

function checkTimestamp(
  rawTimestamp: string,
  options?: TimestampOptions,
): { ok: true; timestamp: number } | { ok: false; reason: VerifyFailureReason } {
  if (!/^\d+$/.test(rawTimestamp)) {
    return { ok: false, reason: "invalid_timestamp" };
  }
  const timestamp = Number.parseInt(rawTimestamp, 10);
  if (!Number.isSafeInteger(timestamp)) {
    return { ok: false, reason: "invalid_timestamp" };
  }
  const tolerance = options?.toleranceSeconds ?? 300;
  if (tolerance > 0) {
    const now = options?.nowSeconds ?? Math.floor(Date.now() / 1000);
    if (Math.abs(now - timestamp) > tolerance) {
      return { ok: false, reason: "timestamp_expired" };
    }
  }
  return { ok: true, timestamp };
}

/** Compute an HMAC-SHA256 digest using the standard Web Crypto API. */
export async function computeHmacSha256(
  secret: RawBody,
  payload: RawBody,
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey(
    "raw",
    toBytes(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, toBytes(payload));
  return new Uint8Array(sig);
}

/** Verify a hex-encoded HMAC-SHA256 signature in constant time. */
export async function verifyHmacSha256(
  secret: RawBody,
  payload: RawBody,
  signatureHex: string,
): Promise<boolean> {
  const provided = hexToBytes(signatureHex);
  if (!provided) return false;
  const expected = await computeHmacSha256(secret, payload);
  return timingSafeEqual(expected, provided);
}

/** Verify a hex-encoded Ed25519 signature using the standard Web Crypto API. */
export async function verifyEd25519(
  publicKeyHex: string,
  payload: RawBody,
  signatureHex: string,
): Promise<boolean> {
  const publicKeyBytes = hexToBytes(publicKeyHex);
  const signatureBytes = hexToBytes(signatureHex);
  if (
    !publicKeyBytes ||
    publicKeyBytes.byteLength !== 32 ||
    !signatureBytes ||
    signatureBytes.byteLength !== 64
  ) {
    return false;
  }

  try {
    const key = await crypto.subtle.importKey(
      "raw",
      publicKeyBytes,
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      signatureBytes,
      toBytes(payload),
    );
  } catch {
    return false;
  }
}

/**
 * Verify a Stripe `Stripe-Signature` header.
 * Supports multiple `v1` signatures for secret rotation windows.
 */
export async function verifyStripe(
  rawBody: RawBody,
  signatureHeader: string | null | undefined,
  secret: string,
  options?: TimestampOptions,
): Promise<VerifyResult> {
  if (!signatureHeader) {
    return { ok: false, reason: "missing_header" };
  }

  let timestampRaw: string | undefined;
  const v1Signatures: string[] = [];

  for (const part of signatureHeader.split(",")) {
    const eqIndex = part.indexOf("=");
    if (eqIndex <= 0) continue;
    const key = part.slice(0, eqIndex).trim();
    const value = part.slice(eqIndex + 1).trim();
    if (!value) continue;

    if (key === "t" && !timestampRaw) {
      timestampRaw = value;
    } else if (key === "v1") {
      v1Signatures.push(value);
    }
  }

  if (!timestampRaw || v1Signatures.length === 0) {
    return { ok: false, reason: "malformed_header" };
  }

  const tsCheck = checkTimestamp(timestampRaw, options);
  if (!tsCheck.ok) {
    return tsCheck;
  }

  const signedPayload = concatBytes(
    encoder.encode(`${timestampRaw}.`),
    toBytes(rawBody),
  );
  const expected = await computeHmacSha256(secret, signedPayload);

  let matched = false;
  for (const candidateHex of v1Signatures) {
    const candidate = hexToBytes(candidateHex);
    if (candidate && timingSafeEqual(expected, candidate)) {
      matched = true;
    }
  }

  return matched ? { ok: true } : { ok: false, reason: "signature_mismatch" };
}

/** Verify a GitHub `X-Hub-Signature-256` header (`sha256=<hex>`). */
export async function verifyGitHub(
  rawBody: RawBody,
  signatureHeader: string | null | undefined,
  secret: string,
): Promise<VerifyResult> {
  if (!signatureHeader) {
    return { ok: false, reason: "missing_header" };
  }
  if (!signatureHeader.startsWith("sha256=")) {
    return { ok: false, reason: "malformed_header" };
  }

  const sigHex = signatureHeader.slice("sha256=".length);
  const valid = await verifyHmacSha256(secret, rawBody, sigHex);
  return valid ? { ok: true } : { ok: false, reason: "signature_mismatch" };
}

/** Verify a Slack `X-Slack-Signature` (`v0=<hex>`) and `X-Slack-Request-Timestamp` pair. */
export async function verifySlack(
  rawBody: RawBody,
  signatureHeader: string | null | undefined,
  timestampHeader: string | null | undefined,
  signingSecret: string,
  options?: TimestampOptions,
): Promise<VerifyResult> {
  if (!signatureHeader || !timestampHeader) {
    return { ok: false, reason: "missing_header" };
  }
  if (!signatureHeader.startsWith("v0=")) {
    return { ok: false, reason: "malformed_header" };
  }

  const tsCheck = checkTimestamp(timestampHeader, options);
  if (!tsCheck.ok) {
    return tsCheck;
  }

  const sigHex = signatureHeader.slice("v0=".length);
  const signedPayload = concatBytes(
    encoder.encode(`v0:${timestampHeader}:`),
    toBytes(rawBody),
  );

  const valid = await verifyHmacSha256(signingSecret, signedPayload, sigHex);
  return valid ? { ok: true } : { ok: false, reason: "signature_mismatch" };
}

/** Verify a Discord Ed25519 webhook using `X-Signature-Ed25519` and `X-Signature-Timestamp`. */
export async function verifyDiscord(
  rawBody: RawBody,
  signatureHeader: string | null | undefined,
  timestampHeader: string | null | undefined,
  publicKeyHex: string,
  options?: TimestampOptions,
): Promise<VerifyResult> {
  if (!signatureHeader || !timestampHeader) {
    return { ok: false, reason: "missing_header" };
  }

  const publicKeyBytes = hexToBytes(publicKeyHex);
  if (!publicKeyBytes || publicKeyBytes.byteLength !== 32) {
    return { ok: false, reason: "invalid_key" };
  }

  if (options?.toleranceSeconds && options.toleranceSeconds > 0) {
    const tsCheck = checkTimestamp(timestampHeader, options);
    if (!tsCheck.ok) {
      return tsCheck;
    }
  }

  const message = concatBytes(encoder.encode(timestampHeader), toBytes(rawBody));
  const valid = await verifyEd25519(publicKeyHex, message, signatureHeader);
  return valid ? { ok: true } : { ok: false, reason: "signature_mismatch" };
}

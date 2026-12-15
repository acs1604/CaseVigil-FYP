/*
 * CaseVigil Stateless Scanner Tokens
 *
 * Signed tokens associate a VirusTotal analysis
 * with the Reporter who initiated the scan.
 *
 * No database storage is required.
 */

export type ScannerTokenPayload = {
  purpose: "FILE_SCAN";
  reporterId: string;
  sha256: string;
  analysisId: string;
  expiresAt: number;
};

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function fromBase64Url(value: string): Uint8Array {
  if (!value || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("Invalid token encoding");
  }

  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");

  const binary = atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, "="));

  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

async function getSigningKey(secret: string): Promise<CryptoKey> {
  if (!secret) {
    throw new Error("Scanner signing secret missing");
  }

  // Derive a purpose-specific key from the existing
  // Better Auth secret, without storing another secret.
  const material = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(`CaseVigil-Scanner-v1:${secret}`),
  );

  return crypto.subtle.importKey(
    "raw",
    material,
    {
      name: "HMAC",
      hash: "SHA-256",
    },
    false,
    ["sign", "verify"],
  );
}

export async function createScannerToken(
  secret: string,
  reporterId: string,
  sha256: string,
  analysisId: string,
): Promise<string> {
  const payload: ScannerTokenPayload = {
    purpose: "FILE_SCAN",
    reporterId,
    sha256,
    analysisId,
    expiresAt: Date.now() + 60 * 60 * 1000,
  };

  const encodedPayload = toBase64Url(encoder.encode(JSON.stringify(payload)));

  const key = await getSigningKey(secret);

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(encodedPayload),
  );

  return encodedPayload + "." + toBase64Url(new Uint8Array(signature));
}

export async function verifyScannerToken(
  secret: string,
  token: string,
  reporterId: string,
): Promise<ScannerTokenPayload | null> {
  try {
    if (!token || token.length > 4096) {
      return null;
    }

    const parts = token.split(".");

    if (parts.length !== 2) {
      return null;
    }

    const [encodedPayload, encodedSignature] = parts;

    const key = await getSigningKey(secret);

    const signatureBytes = fromBase64Url(encodedSignature);

    // Create an ArrayBuffer-backed copy for Web Crypto.
    const signatureBuffer = new ArrayBuffer(signatureBytes.byteLength);
    new Uint8Array(signatureBuffer).set(signatureBytes);

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      signatureBuffer,
      encoder.encode(encodedPayload),
    );

    if (!valid) {
      return null;
    }

    const payload = JSON.parse(
      decoder.decode(fromBase64Url(encodedPayload)),
    ) as ScannerTokenPayload;

    if (
      payload.purpose !== "FILE_SCAN" ||
      payload.reporterId !== reporterId ||
      !Number.isSafeInteger(payload.expiresAt) ||
      payload.expiresAt <= Date.now() ||
      payload.expiresAt > Date.now() + 60 * 60 * 1000 ||
      typeof payload.sha256 !== "string" ||
      !/^[a-f0-9]{64}$/.test(payload.sha256) ||
      typeof payload.analysisId !== "string" ||
      payload.analysisId.length === 0 ||
      payload.analysisId.length > 1024 ||
      payload.analysisId.includes("/")
    ) {
      return null;
    }

    return payload;
  } catch {
    return null;
  }
}

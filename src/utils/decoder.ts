/**
 * Attempts URL decoding, returning decoded string or original if unchanged or error.
 */
export function safeUrlDecode(str: string): string {
  try {
    const decoded = decodeURIComponent(str.replace(/\+/g, ' '));
    return decoded;
  } catch {
    return str;
  }
}

/**
 * Attempts Base64 decoding if text matches Base64 format.
 */
export function safeBase64Decode(str: string): string | null {
  const cleaned = str.trim();
  if (!/^[A-Za-z0-9+/=]{8,}$/.test(cleaned)) {
    return null;
  }
  try {
    const decoded = atob(cleaned);
    if (/[\x20-\x7E\s]{4,}/.test(decoded)) {
      return decoded;
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Decodes hex sequences like \x27 or 0x27 or %27
 */
export function safeHexDecode(str: string): string {
  try {
    return str.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) =>
      String.fromCharCode(parseInt(hex, 16))
    ).replace(/0x([0-9a-fA-F]{2})/g, (_, hex) =>
      String.fromCharCode(parseInt(hex, 16))
    );
  } catch {
    return str;
  }
}

/**
 * Decodes Unicode escapes like \u0027 or &#x27; or &#39;
 */
export function safeUnicodeDecode(str: string): string {
  try {
    return str
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) =>
        String.fromCharCode(parseInt(hex, 16))
      )
      .replace(/&#x([0-9a-fA-F]{1,4});/g, (_, hex) =>
        String.fromCharCode(parseInt(hex, 16))
      )
      .replace(/&#([0-9]{1,5});/g, (_, dec) =>
        String.fromCharCode(parseInt(dec, 10))
      );
  } catch {
    return str;
  }
}

/**
 * Pipeline helper for multi-stage decoding
 */
export function decodePayloadPipeline(rawPayload: string) {
  const urlDecoded = safeUrlDecode(rawPayload);
  const base64Decoded = safeBase64Decode(rawPayload) || safeBase64Decode(urlDecoded);
  const hexDecoded = safeHexDecode(safeUnicodeDecode(urlDecoded));

  return {
    urlDecoded,
    base64Decoded,
    hexDecoded: hexDecoded !== urlDecoded ? hexDecoded : null,
  };
}

export interface PayloadView {
  label: string;
  content: string;
}

/**
 * Scans text for embedded Base64 blobs and returns their decoded contents
 * (printable text only). Surfaces payloads smuggled inside encoded uploads,
 * tokens, serialized streams or double-wrapped query values.
 */
export function extractBase64Blobs(text: string): string[] {
  const candidates = text.match(/[A-Za-z0-9+/]{16,}={0,2}/g) || [];
  const decoded: string[] = [];
  for (const candidate of candidates) {
    const out = safeBase64Decode(candidate);
    if (out && out.length >= 4 && decoded.indexOf(out) === -1) {
      decoded.push(out);
    }
  }
  return decoded;
}

/**
 * Builds the ordered decoding views for a payload:
 * raw -> url-1..n (recursive) -> hex-unicode -> base64 blob contents.
 * The detection engine scans every view so obfuscated payloads are still
 * caught, and the view index doubles as an obfuscation-confidence signal.
 */
export function buildPayloadViews(rawPayload: string, maxUrlDepth: number = 4): PayloadView[] {
  const views: PayloadView[] = [{ label: 'raw', content: rawPayload }];
  let current = rawPayload;
  for (let i = 1; i <= maxUrlDepth; i++) {
    const next = safeUrlDecode(current);
    if (next === current) break;
    views.push({ label: `url-${i}`, content: next });
    current = next;
  }
  const hex = safeHexDecode(safeUnicodeDecode(current));
  if (hex !== current) {
    views.push({ label: 'hex-unicode', content: hex });
  }
  const rawBlobs = extractBase64Blobs(rawPayload);
  const nestedBlobs = extractBase64Blobs(current).filter((b) => rawBlobs.indexOf(b) === -1);
  const blobs = rawBlobs.concat(nestedBlobs);
  if (blobs.length > 0) {
    views.push({ label: 'base64', content: blobs.join(' ') });
  }
  return views;
}

/**
 * Detect suspicious OWASP tokens with categorization
 */
export function detectSuspiciousTokens(payload: string): Array<{ token: string; category: string }> {
  const tokens: Array<{ token: string; category: string }> = [];

  const sqli = [/union\s+(all\s+)?select/i, /or\s+1=1/i, /sleep\(\d+\)/i, /--/i, /information_schema/i];
  const xss = [/<script[^>]*>/i, /javascript:/i, /onerror\s*=/i, /onload\s*=/i, /document\.cookie/i];
  const lfi = [/\.\.\//i, /\/etc\/passwd/i, /win\.ini/i];
  const ssrf = [/169\.254\.169\.254/i, /localhost/i, /metadata/i];
  const rce = [/;\s*(cat|whoami|ls)/i, /\|\s*nc/i, /\$\(whoami\)/i];

  for (const regex of sqli) {
    const m = payload.match(regex);
    if (m) tokens.push({ token: m[0], category: 'SQLi Signature' });
  }
  for (const regex of xss) {
    const m = payload.match(regex);
    if (m) tokens.push({ token: m[0], category: 'XSS Vector' });
  }
  for (const regex of lfi) {
    const m = payload.match(regex);
    if (m) tokens.push({ token: m[0], category: 'Path Traversal' });
  }
  for (const regex of ssrf) {
    const m = payload.match(regex);
    if (m) tokens.push({ token: m[0], category: 'SSRF Cloud IMDS' });
  }
  for (const regex of rce) {
    const m = payload.match(regex);
    if (m) tokens.push({ token: m[0], category: 'OS Command Execution' });
  }

  return tokens;
}

/**
 * Resource bounds for payload analysis.
 *
 * The detection rules are regex-based, and several of them (e.g.
 * `select\s+.*?\s+from`) contain nested quantifiers whose worst case is
 * super-linear in the length of the subject string. Without a cap, a single
 * hostile request with a multi-megabyte nested-encoded body can wedge the
 * analysis loop. Production WAFs bound the same thing via request-size limits;
 * these constants apply that policy at the analysis boundary so an
 * attacker-controlled payload can never set the engine's own cost.
 *
 * {@link MAX_SCAN_LENGTH} bounds the subject of every rule, so total rule
 * evaluation stays constant regardless of how large the ingested log is.
 */
export const MAX_SCAN_LENGTH = 8192;

/** Cumulative ceiling on the characters held across all generated views. */
export const MAX_VIEW_BUDGET = 32768;

/** Longest base64 run considered as an embedded blob. */
export const MAX_BLOB_LENGTH = 4096;

/** Most decoded blob payloads retained per field. */
export const MAX_BLOB_COUNT = 32;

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
  const scanned = text.length > MAX_SCAN_LENGTH ? text.slice(0, MAX_SCAN_LENGTH) : text;
  // Bound the candidate run length so a single unbroken base64 string cannot
  // force a large decode, and stop once enough distinct blobs are collected.
  const candidates =
    scanned.match(/[A-Za-z0-9+/]{16,4096}={0,2}/g) || [];
  const decoded: string[] = [];
  const seen = new Set<string>();
  for (const candidate of candidates) {
    if (candidate.length > MAX_BLOB_LENGTH) continue;
    if (decoded.length >= MAX_BLOB_COUNT) break;
    const out = safeBase64Decode(candidate);
    if (out && out.length >= 4 && !seen.has(out)) {
      seen.add(out);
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
 *
 * Input is bounded by {@link MAX_SCAN_LENGTH} and the views are bounded by
 * {@link MAX_VIEW_BUDGET}, so the analysis cost is independent of payload size.
 */
export function buildPayloadViews(rawPayload: string, maxUrlDepth: number = 4): PayloadView[] {
  const bounded = rawPayload.length > MAX_SCAN_LENGTH ? rawPayload.slice(0, MAX_SCAN_LENGTH) : rawPayload;
  const views: PayloadView[] = [{ label: 'raw', content: bounded }];
  let current = bounded;
  let budget = bounded.length;
  for (let i = 1; i <= maxUrlDepth; i++) {
    const next = safeUrlDecode(current);
    if (next === current) break;
    if (budget + next.length > MAX_VIEW_BUDGET) break;
    views.push({ label: `url-${i}`, content: next });
    budget += next.length;
    current = next;
  }
  const hex = safeHexDecode(safeUnicodeDecode(current));
  if (hex !== current) {
    views.push({ label: 'hex-unicode', content: hex });
  }
  const rawBlobs = extractBase64Blobs(rawPayload);
  const seenBlobs = new Set(rawBlobs);
  const blobs = rawBlobs.concat(
    extractBase64Blobs(current).filter((b) => {
      if (seenBlobs.has(b)) return false;
      seenBlobs.add(b);
      return true;
    })
  );
  if (blobs.length > 0) {
    views.push({ label: 'base64', content: blobs.join(' ').slice(0, MAX_VIEW_BUDGET) });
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

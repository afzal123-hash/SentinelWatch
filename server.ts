import express from 'express';
import path from 'path';
import { GoogleGenAI } from '@google/genai';
import dotenv from 'dotenv';

dotenv.config();

const app = express();
const PORT = Number(process.env.PORT || 3000);
const MAX_BODY_SIZE = process.env.MAX_BODY_SIZE || '5mb';

app.use(express.json({ limit: MAX_BODY_SIZE }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));

// Structured request logging (JSON on one line per request for easy grep/shipping)
app.use((req, res, next) => {
  const start = process.hrtime.bigint();
  res.on('finish', () => {
    const durMs = Number(process.hrtime.bigint() - start) / 1e6;
    console.log(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: 'info',
        msg: 'request',
        method: req.method,
        path: req.originalUrl,
        status: res.statusCode,
        durMs: Math.round(durMs * 10) / 10,
        ip: req.ip,
      })
    );
  });
  next();
});

// Baseline security headers (no helmet dependency; the surface is tiny)
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy', "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'");
  next();
});

// Lazy Gemini Client Initialization
let aiClient: GoogleGenAI | null = null;
function getGeminiClient(): GoogleGenAI | null {
  if (!aiClient && process.env.GEMINI_API_KEY) {
    try {
      aiClient = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });
    } catch (e) {
      console.error(JSON.stringify({
        ts: new Date().toISOString(),
        level: 'error',
        msg: 'Gemini client initialization failed',
        error: e instanceof Error ? e.message : 'unknown error',
      }));
    }
  }
  return aiClient;
}

// ==========================================
// API ROUTES
// ==========================================

// Health Check
app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    app: 'SentinelWatch WAF Intelligence',
    time: new Date().toISOString(),
  });
});

// IP Geolocation Lookup proxy to ip-api.com
app.get('/api/ip-enrich/:ip', async (req, res) => {
  const { ip } = req.params;
  try {
    // Avoid lookup for local/bogon IPs
    if (ip.startsWith('127.') || ip.startsWith('10.') || ip.startsWith('192.168.')) {
      return res.json({
        ip,
        country: 'Local Network',
        countryCode: 'LAN',
        city: 'Private Subnet',
        isp: 'Internal Loopback',
        asn: 'AS0',
      });
    }

    const response = await fetch(`http://ip-api.com/json/${ip}?fields=status,country,countryCode,city,isp,as`);
    if (response.ok) {
      const data = await response.json();
      if (data.status === 'success') {
        return res.json({
          ip,
          country: data.country || 'Unknown',
          countryCode: data.countryCode || 'XX',
          city: data.city || 'Unknown',
          isp: data.isp || 'Unknown ISP',
          asn: data.as || 'AS0',
        });
      }
    }
  } catch (err) {
    console.error(JSON.stringify({
      ts: new Date().toISOString(),
      level: 'error',
      msg: 'IP enrichment lookup failed',
      error: err instanceof Error ? err.message : 'unknown error',
    }));
  }

  // Fallback
  res.json({
    ip,
    country: 'Unknown',
    countryCode: 'XX',
    city: 'Unknown',
    isp: 'Unknown ISP',
    asn: 'AS0',
  });
});

// AI SOC Triage Analysis Endpoint using Gemini API.
// NOTE: still unauthenticated (demo-only proxy), but rate-limited to a
// generous per-IP budget so a misbehaving client cannot run up the Gemini bill.
// For a public deployment, also require an auth token.
const RATE_LIMIT_MAX = 20;
const RATE_LIMIT_WINDOW_MS = 60_000;
const rateHits = new Map<string, number[]>();

function rateLimit(_req: express.Request, res: express.Response, next: express.NextFunction) {
  const now = Date.now();
  const key = _req.ip || 'unknown';
  const windowStart = now - RATE_LIMIT_WINDOW_MS;
  const recent = (rateHits.get(key) || []).filter((t) => t > windowStart);

  if (recent.length >= RATE_LIMIT_MAX) {
    res.status(429).json({ error: 'Too many AI analysis requests. Try again shortly.' });
    return;
  }

  recent.push(now);
  if (recent.length === 1) {
    // Opportunistic prune so the map does not grow without bound.
    for (const [k, v] of rateHits) {
      if (v.every((t) => t <= windowStart)) rateHits.delete(k);
    }
  }
  rateHits.set(key, recent);
  next();
}

app.post('/api/gemini/analyze', rateLimit, async (req, res) => {
  const { logEvent } = req.body;
  if (!logEvent || typeof logEvent !== 'object') {
    return res.status(400).json({ error: 'Missing logEvent in request body' });
  }

  const ai = getGeminiClient();
  if (!ai) {
    return res.json({
      analysis: null,
      message: 'GEMINI_API_KEY environment variable is not configured. Falling back to local threat engine.',
    });
  }

  try {
    const prompt = `You are a Senior Tier-3 SOC Analyst & Application Security Engineer analyzing a Web Application Firewall (WAF) block event.
    
    Log Details:
    - Client IP: ${logEvent.clientIp} (${logEvent.country || 'Unknown Geolocation'}, ISP: ${logEvent.isp || 'Unknown'})
    - Request Method & URI: ${logEvent.method} ${logEvent.uri}
    - Query Parameters: ${logEvent.queryString || 'None'}
    - Request Payload Body: ${logEvent.requestBody || 'None'}
    - User Agent: ${logEvent.userAgent}
    - WAF Action: ${logEvent.action} (Status Code: ${logEvent.statusCode})
    - Threat Category: ${logEvent.attackCategory}
    - Severity: ${logEvent.severity}
    - Risk Score: ${logEvent.riskScore}/100
    - Matched WAF Rules: ${JSON.stringify(logEvent.matchedRules)}

    Provide a concise, professional SOC Triage Incident Report in Markdown format with 3 distinct sections:
    1. **Attacker Intent & Exploit Analysis**: Explain what the attacker was trying to accomplish, decoding any obfuscation or payload patterns.
    2. **Root Cause & Business Impact**: Assess potential risk to backend database or infrastructure if the WAF were bypassed.
    3. **Actionable SOC Remediation Steps**: Provide 3 step-by-step developer/sysadmin fixes (e.g., parameterized queries, Content Security Policy, firewall block rules, AWS IMDS protection).`;

    const response = await ai.models.generateContent({
      model: 'gemini-3.6-flash',
      contents: prompt,
    });

    const analysisText = response.text || 'Analysis generation completed with no text.';
    return res.json({ analysis: analysisText });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    console.error(JSON.stringify({
      ts: new Date().toISOString(),
      level: 'error',
      msg: 'Gemini analysis request failed',
      error: message,
    }));
    return res.status(500).json({
      error: 'Failed to generate AI Security Analysis',
    });
  }
});

// ==========================================
// VITE MIDDLEWARE SETUP (dev only)
// ==========================================
async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    // vite is a build-time dependency and is only loaded in development.
    // Lazy import keeps it out of the production runtime node_modules.
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    // SPA fallback: unknown /api routes return JSON 404 instead of index.html,
    // unknown non-API routes serve the SPA for client-side routing.
    app.get('*', (req, res) => {
      if (req.path.startsWith('/api/')) {
        return res.status(404).json({ error: 'Not found' });
      }
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(JSON.stringify({
      ts: new Date().toISOString(),
      level: 'info',
      msg: `SentinelWatch WAF server listening on http://0.0.0.0:${PORT}`,
      port: PORT,
    }));
  });

  server.on('error', (err) => {
    console.error(JSON.stringify({
      ts: new Date().toISOString(),
      level: 'fatal',
      msg: 'Failed to start HTTP server',
      error: err.message,
    }));
    process.exit(1);
  });

  // Graceful shutdown: stop accepting connections, drain in-flight requests,
  // then exit. Force-exit after 15s so the process never hangs a rollout.
  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(JSON.stringify({
      ts: new Date().toISOString(),
      level: 'info',
      msg: `Received ${signal}; draining connections`,
      signal,
    }));
    server.close(() => {
      console.log(JSON.stringify({
        ts: new Date().toISOString(),
        level: 'info',
        msg: 'HTTP server closed, exiting',
      }));
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 15000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

startServer().catch((err) => {
  console.error(JSON.stringify({
    ts: new Date().toISOString(),
    level: 'fatal',
    msg: 'Startup failed',
    error: err instanceof Error ? err.message : String(err),
  }));
  process.exit(1);
});

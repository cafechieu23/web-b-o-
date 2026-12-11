import crypto from 'crypto';
import express from 'express';
import http from 'http';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

const SHEET_ID_REGEX = /^[a-zA-Z0-9_-]{10,120}$/;
const GID_REGEX = /^\d{1,20}$/;
const SHEET_NAME_REGEX = /^[\p{L}\p{N}\s_.-]{1,80}$/u;
const MAX_REDIRECTS = 4;
const MAX_CSV_BYTES = 10 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 12000;
const SHEET_CACHE_TTL_MS = 5 * 60 * 1000;
const MAX_SHEET_CACHE_ENTRIES = 24;
const sheetCsvCache = new Map<string, { body: string; cachedAt: number }>();

function getCachedSheetCsv(key: string): string | null {
  const entry = sheetCsvCache.get(key);
  if (!entry) return null;
  if (Date.now() - entry.cachedAt > SHEET_CACHE_TTL_MS) {
    sheetCsvCache.delete(key);
    return null;
  }
  return entry.body;
}

function setCachedSheetCsv(key: string, body: string): void {
  if (sheetCsvCache.size >= MAX_SHEET_CACHE_ENTRIES) {
    const oldestKey = sheetCsvCache.keys().next().value;
    if (oldestKey) sheetCsvCache.delete(oldestKey);
  }
  sheetCsvCache.set(key, { body, cachedAt: Date.now() });
}

// Server-side passcode verification (process.env.ACCESS_PASSCODE overrides default branch hotline verifier)
const PASSCODE_SALT = 'ftel_vtu_gate_2026';
const DEFAULT_PASSCODE_SCRYPT_HEX =
  'dac5cb54f10b3ee0128baaa5d27ec50c55c80ed243524ebf99a784c887c964ca';
const SESSION_SIGNING_KEY =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16
    ? Buffer.from(process.env.SESSION_SECRET, 'utf8')
    : crypto.randomBytes(32);
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;

// In-memory brute-force rate limiter per IP (15 failed attempts / 5 min)
const RATE_WINDOW_MS = 5 * 60 * 1000;
const MAX_FAILED_ATTEMPTS = 15;
const failedAttempts = new Map<string, { count: number; resetAt: number }>();

function getExpectedPasscodeHash(): Buffer {
  const envCode = (process.env.ACCESS_PASSCODE || '').trim();
  if (envCode) {
    return crypto.scryptSync(envCode, PASSCODE_SALT, 32);
  }
  return Buffer.from(DEFAULT_PASSCODE_SCRYPT_HEX, 'hex');
}

function verifyPasscodeServer(candidate: string): boolean {
  const clean = candidate.trim();
  if (!clean || clean.length > 64) return false;
  const candidateHash = crypto.scryptSync(clean, PASSCODE_SALT, 32);
  const expectedHash = getExpectedPasscodeHash();
  if (candidateHash.length !== expectedHash.length) return false;
  return crypto.timingSafeEqual(candidateHash, expectedHash);
}

function issueAccessToken(): { token: string; expiresAt: number } {
  const expiresAt = Date.now() + TOKEN_TTL_MS;
  const nonce = crypto.randomBytes(12).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({ scope: 'branch_viewer', exp: expiresAt, jti: nonce }),
    'utf8'
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SIGNING_KEY).update(payload).digest('base64url');
  return { token: `${payload}.${sig}`, expiresAt };
}

function verifyAccessToken(rawToken: string | undefined): boolean {
  if (!rawToken || typeof rawToken !== 'string') return false;
  const parts = rawToken.split('.');
  if (parts.length !== 2) return false;
  const [payload, sig] = parts;
  if (!payload || !sig) return false;

  const expectedSig = crypto
    .createHmac('sha256', SESSION_SIGNING_KEY)
    .update(payload)
    .digest('base64url');

  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return false;
  }

  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      scope?: string;
      exp?: number;
    };
    return parsed.scope === 'branch_viewer' && typeof parsed.exp === 'number' && parsed.exp > Date.now();
  } catch {
    return false;
  }
}

function extractBearerToken(authHeader: string | undefined): string | undefined {
  if (!authHeader || typeof authHeader !== 'string') return undefined;
  const match = /^Bearer\s+([A-Za-z0-9._-]+)$/.exec(authHeader.trim());
  return match ? match[1] : undefined;
}

function isAllowedGoogleHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === 'docs.google.com' || lower.endsWith('.googleusercontent.com');
}

async function fetchGoogleCsvSafely(initialUrl: string): Promise<{ status: number; body: string }> {
  let currentUrl = initialUrl;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);

  try {
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      const parsed = new URL(currentUrl);
      if (parsed.protocol !== 'https:' || !isAllowedGoogleHost(parsed.hostname)) {
        throw new Error('Blocked outbound host outside Google Sheets allowlist');
      }

      const response = await fetch(parsed.toString(), {
        method: 'GET',
        redirect: 'manual',
        cache: 'no-store',
        signal: controller.signal,
        headers: {
          'User-Agent': 'FTEL-VTU-Executive-Dashboard/1.0',
          Accept: 'text/csv, text/plain;q=0.9, */*;q=0.5',
          'Cache-Control': 'no-cache, no-store, max-age=0',
          Pragma: 'no-cache',
        },
      });

      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location');
        if (!location) {
          throw new Error('Redirect response missing Location header');
        }
        currentUrl = new URL(location, parsed).toString();
        continue;
      }

      if (!response.ok) {
        return { status: response.status, body: '' };
      }

      const contentLength = Number(response.headers.get('content-length') || '0');
      if (contentLength > MAX_CSV_BYTES) {
        throw new Error('CSV payload exceeds size limit');
      }

      const text = await response.text();
      if (Buffer.byteLength(text, 'utf8') > MAX_CSV_BYTES) {
        throw new Error('CSV payload exceeds size limit');
      }

      return { status: 200, body: text };
    }

    throw new Error('Too many redirects from Google Sheets');
  } finally {
    clearTimeout(timer);
  }
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '48kb' }));

  // Server-side viewer passcode verification endpoint
  app.post('/api/access/verify', (req, res) => {
    const ip = String(req.ip || req.socket.remoteAddress || 'unknown');
    const now = Date.now();
    const record = failedAttempts.get(ip);

    if (record && record.resetAt > now && record.count >= MAX_FAILED_ATTEMPTS) {
      res.status(429).json({
        ok: false,
        error: 'Bạn đã nhập sai quá nhiều lần. Vui lòng thử lại sau vài phút.',
      });
      return;
    }

    const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode : '';
    if (!verifyPasscodeServer(passcode)) {
      const nextCount = record && record.resetAt > now ? record.count + 1 : 1;
      failedAttempts.set(ip, {
        count: nextCount,
        resetAt: record && record.resetAt > now ? record.resetAt : now + RATE_WINDOW_MS,
      });
      res.status(401).json({
        ok: false,
        error: 'Mã truy cập không chính xác. Vui lòng kiểm tra lại.',
      });
      return;
    }

    failedAttempts.delete(ip);
    const { token, expiresAt } = issueAccessToken();
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({ ok: true, token, expiresAt });
  });

  app.get('/api/sheets-csv', async (req, res) => {
    const token = extractBearerToken(req.headers.authorization);
    if (!verifyAccessToken(token)) {
      res.status(401).json({ error: 'Vui lòng nhập mã truy cập nội bộ để xem dữ liệu.' });
      return;
    }

    const rawSheetId = typeof req.query.sheetId === 'string' ? req.query.sheetId.trim() : '';
    const rawGid = typeof req.query.gid === 'string' ? req.query.gid.trim() : '';
    const rawSheetName = typeof req.query.sheet === 'string' ? req.query.sheet.trim() : '';

    if (!SHEET_ID_REGEX.test(rawSheetId)) {
      res.status(400).json({ error: 'sheetId không hợp lệ' });
      return;
    }

    if (rawGid && !GID_REGEX.test(rawGid)) {
      res.status(400).json({ error: 'gid không hợp lệ' });
      return;
    }

    if (rawSheetName && !SHEET_NAME_REGEX.test(rawSheetName)) {
      res.status(400).json({ error: 'Tên tab không hợp lệ' });
      return;
    }

    const forceRefresh = req.query.force === '1' || req.query.refresh === '1';
    const cacheKey = `${rawSheetId}:${rawGid || '0'}:${rawSheetName || ''}`;
    if (!forceRefresh) {
      const cached = getCachedSheetCsv(cacheKey);
      if (cached !== null) {
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Cache-Control', 'private, max-age=60');
        res.setHeader('X-Cache', 'HIT');
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.status(200).send(cached);
        return;
      }
    }

    const safeId = encodeURIComponent(rawSheetId);
    const cacheBuster = `${Date.now()}_${Math.floor(Math.random() * 100000)}`;
    const candidateUrls = rawSheetName
      ? [
          `https://docs.google.com/spreadsheets/d/${safeId}/gviz/tq?tqx=out:csv&sheet=${encodeURIComponent(rawSheetName)}&_cb=${cacheBuster}`,
        ]
      : [
          `https://docs.google.com/spreadsheets/d/${safeId}/export?format=csv&gid=${encodeURIComponent(rawGid || '0')}&_cb=${cacheBuster}`,
          `https://docs.google.com/spreadsheets/d/${safeId}/gviz/tq?tqx=out:csv&gid=${encodeURIComponent(rawGid || '0')}&_cb=${cacheBuster}`,
        ];

    let lastStatus = 502;
    let lastError = 'Không thể tải CSV từ Google Sheets';

    for (const targetUrl of candidateUrls) {
      try {
        const result = await fetchGoogleCsvSafely(targetUrl);
        if (result.status !== 200) {
          lastStatus = result.status === 404 ? 404 : 502;
          lastError = `Google Sheets trả về mã lỗi ${result.status}`;
          continue;
        }

        const trimmed = result.body.trimStart();
        if (!trimmed || trimmed.startsWith('<!DOCTYPE') || trimmed.startsWith('<html')) {
          lastStatus = 422;
          lastError = 'Google Sheet chưa bật chia sẻ công khai hoặc không có dữ liệu CSV';
          continue;
        }

        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
        res.setHeader('Pragma', 'no-cache');
        res.setHeader('Expires', '0');
        setCachedSheetCsv(cacheKey, result.body);
        res.setHeader('X-Cache', 'MISS');
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.status(200).send(result.body);
        return;
      } catch (err) {
        lastStatus = 502;
        lastError = err instanceof Error ? err.message : 'Không thể tải CSV từ Google Sheets';
      }
    }

    res.status(lastStatus).json({ error: lastError });
  });


  app.post('/api/ai/ask', async (req, res) => {
    const token = extractBearerToken(req.headers.authorization);
    if (!verifyAccessToken(token)) {
      res.status(401).json({ error: 'Vui lòng nhập mã truy cập nội bộ để sử dụng Trợ lý AI.' });
      return;
    }

    const apiKey = (process.env.GEMINI_API_KEY || '').trim();
    if (!apiKey) {
      res.status(503).json({
        error: 'Chưa cấu hình GEMINI_API_KEY trên máy chủ. Đang sử dụng bộ phân tích cục bộ.',
      });
      return;
    }

    const question = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
    const contextSummary =
      typeof req.body?.contextSummary === 'string' ? req.body.contextSummary.slice(0, 18000) : '';

    if (!question || question.length > 1000) {
      res.status(400).json({ error: 'Câu hỏi không hợp lệ hoặc quá dài.' });
      return;
    }

    try {
      const { GoogleGenAI } = await import('@google/genai');
      const ai = new GoogleGenAI({ apiKey });
      const systemPrompt =
        'Bạn là Trợ lý Điều hành BI cấp cao của FPT Telecom Chi nhánh Vũng Tàu. ' +
        'Chỉ trả lời dựa trên số liệu thực tế trong ngữ cảnh được cung cấp, bằng tiếng Việt ngắn gọn, sắc bén, dùng gạch đầu dòng hoặc mẫu tin Zalo sẵn sàng copy. ' +
        'Không bịa đặt con số không có trong dữ liệu.';

      const response = await ai.models.generateContent({
        model: 'gemini-2.5-flash',
        contents: `${systemPrompt}

=== DỮ LIỆU ĐIỀU HÀNH HIỆN TẠI ===
${contextSummary}

=== CÂU HỎI CỦA BAN GIÁM ĐỐC ===
${question}`,
      });

      const answer = response.text || 'Không có phản hồi từ Gemini.';
      res.status(200).json({ ok: true, answer, model: 'gemini-2.5-flash' });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Lỗi kết nối Gemini API';
      res.status(502).json({ error: msg });
    }
  });

  const httpServer = http.createServer(app);

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        ws: { server: httpServer },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.use((_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});

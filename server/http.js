/**
 * Infraestrutura HTTP mínima sobre node:http, sem dependências:
 * roteador com parâmetros, leitura de JSON com limite, erros padronizados,
 * CORS opcional, cabeçalhos de segurança, limite de requisições e arquivos
 * estáticos com proteção contra path traversal.
 */
import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, isAbsolute, join, normalize, relative } from 'node:path';

export class HttpError extends Error {
  /**
   * @param {number} status
   * @param {string} code identificador estável, em inglês (ex.: "validation_failed")
   * @param {string} message mensagem para pessoas, em português
   * @param {object} [details]
   */
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
};

const STATIC_CSP = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'";

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.json': 'application/json; charset=utf-8',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.txt': 'text/plain; charset=utf-8',
};

/** Resposta JSON (ou vazia com 204). */
export function sendJson(res, status, body, headers = {}) {
  const payload = status === 204 || body === undefined ? '' : JSON.stringify(body);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    ...(payload ? { 'Content-Type': 'application/json; charset=utf-8' } : {}),
    'Cache-Control': 'no-store',
    ...res.extraHeaders,
    ...headers,
  });
  res.end(payload);
}

export function sendText(res, status, text, contentType, headers = {}) {
  res.writeHead(status, { ...SECURITY_HEADERS, 'Content-Type': contentType, ...res.extraHeaders, ...headers });
  res.end(text);
}

/**
 * Lê o corpo como JSON. Exige Content-Type application/json: formulários de
 * outros sites não conseguem enviá-lo sem preflight de CORS.
 */
export async function readJson(req, { limit = 16 * 1024 } = {}) {
  const type = String(req.headers['content-type'] ?? '');
  if (!/^application\/json\b/i.test(type)) throw new HttpError(415, 'unsupported_media_type', 'Envie o corpo como application/json.');
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > limit) throw new HttpError(413, 'payload_too_large', `O corpo passa do limite de ${limit} bytes.`);
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw new HttpError(413, 'payload_too_large', `O corpo passa do limite de ${limit} bytes.`);
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  if (!text.trim()) throw new HttpError(400, 'invalid_json', 'Corpo vazio: envie um objeto JSON.');
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new HttpError(400, 'invalid_json', 'JSON inválido.');
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new HttpError(400, 'invalid_json', 'O corpo deve ser um objeto JSON.');
  return data;
}

/** Lê o corpo cru (texto), com limite. Usado em importações (CSV, vCard). */
export async function readText(req, { limit = 512 * 1024 } = {}) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw new HttpError(413, 'payload_too_large', `O arquivo passa do limite de ${Math.round(limit / 1024)} KB.`);
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8').replace(/^﻿/, '');
}

/** Limite de requisições por chave numa janela deslizante. */
export function createRateLimiter({ limit = 120, windowMs = 60_000, now = () => Date.now() } = {}) {
  const hits = new Map();
  return {
    check(key) {
      const t = now();
      const recent = (hits.get(key) ?? []).filter((ts) => t - ts < windowMs);
      if (recent.length >= limit) {
        hits.set(key, recent);
        return { ok: false, retryAfter: Math.max(1, Math.ceil((windowMs - (t - recent[0])) / 1000)), remaining: 0 };
      }
      recent.push(t);
      hits.set(key, recent);
      if (hits.size > 10_000) hits.delete(hits.keys().next().value);
      return { ok: true, remaining: limit - recent.length };
    },
  };
}

/** Compila "/api/links/:slug" em regex com grupos nomeados. */
function compile(pattern) {
  const source = pattern
    .split('/')
    .map((part) => (part.startsWith(':') ? `(?<${part.slice(1)}>[^/]+)` : part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
    .join('/');
  return new RegExp(`^${source}$`);
}

export function createRouter() {
  const routes = [];
  const router = {
    add(method, pattern, handler, options = {}) {
      routes.push({ method, regex: compile(pattern), handler, options });
      return router;
    },
    get: (p, h, o) => router.add('GET', p, h, o),
    post: (p, h, o) => router.add('POST', p, h, o),
    put: (p, h, o) => router.add('PUT', p, h, o),
    patch: (p, h, o) => router.add('PATCH', p, h, o),
    delete: (p, h, o) => router.add('DELETE', p, h, o),

    /** @returns {{ route, params } | { allowed: string[] } | null} */
    match(method, pathname) {
      const allowed = [];
      for (const route of routes) {
        const m = route.regex.exec(pathname);
        if (!m) continue;
        if (route.method === method || (method === 'HEAD' && route.method === 'GET')) {
          const params = {};
          for (const [k, v] of Object.entries(m.groups ?? {})) {
            try {
              params[k] = decodeURIComponent(v);
            } catch {
              throw new HttpError(400, 'bad_request', 'Parâmetro de URL inválido.');
            }
          }
          return { route, params };
        }
        allowed.push(route.method);
      }
      return allowed.length ? { allowed: [...new Set(allowed)] } : null;
    },
  };
  return router;
}

async function serveStatic(req, res, staticDir, pathname) {
  if (!staticDir || !['GET', 'HEAD'].includes(req.method)) return false;
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return false;
  }
  let file = join(staticDir, normalize(decoded === '/' ? '/index.html' : decoded));
  const rel = relative(staticDir, file);
  if (rel.startsWith('..') || isAbsolute(rel)) return false;
  try {
    if ((await stat(file)).isDirectory()) file = join(file, 'index.html');
    const body = await readFile(file);
    res.writeHead(200, {
      ...SECURITY_HEADERS,
      'Content-Security-Policy': STATIC_CSP,
      'Content-Type': MIME[extname(file)] ?? 'application/octet-stream',
      'Cache-Control': rel.startsWith('assets') ? 'public, max-age=31536000, immutable' : 'no-cache',
    });
    res.end(req.method === 'HEAD' ? undefined : body);
    return true;
  } catch {
    return false;
  }
}

/**
 * Cria o servidor.
 * @param {object} o
 * @param {ReturnType<typeof createRouter>} o.router
 * @param {string|null} [o.staticDir] pasta do build para servir em produção
 * @param {string[]} [o.corsOrigins] origens liberadas para chamadas de outros sites ("*" = qualquer)
 * @param {{ limit: number, windowMs: number }} [o.rateLimit]
 * @param {boolean} [o.trustProxy] usa X-Forwarded-For para identificar o cliente
 * @param {(req, res, url) => Promise<boolean>} [o.fallback] rota extra antes dos estáticos (ex.: redirecionamento)
 */
export function createHttpServer({ router, staticDir = null, corsOrigins = [], rateLimit = { limit: 120, windowMs: 60_000 }, trustProxy = false, fallback = null, apiPrefix = '/api/', now }) {
  const limiter = createRateLimiter({ ...rateLimit, now });

  const server = createServer(async (req, res) => {
    res.extraHeaders = {};
    let url;
    try {
      url = new URL(req.url, 'http://localhost');
    } catch {
      return sendJson(res, 400, { error: { code: 'bad_request', message: 'URL inválida.' } });
    }

    const origin = req.headers.origin;
    const corsAllowed = origin && (corsOrigins.includes('*') || corsOrigins.includes(origin));
    if (corsAllowed && url.pathname.startsWith(apiPrefix)) {
      res.extraHeaders['Access-Control-Allow-Origin'] = corsOrigins.includes('*') ? '*' : origin;
      res.extraHeaders['Access-Control-Expose-Headers'] = 'ETag, Location, Retry-After, X-Total-Count, X-RateLimit-Remaining';
      if (!corsOrigins.includes('*')) res.extraHeaders.Vary = 'Origin';
    }
    if (req.method === 'OPTIONS' && url.pathname.startsWith(apiPrefix)) {
      if (!corsAllowed) return sendJson(res, 403, { error: { code: 'cors_forbidden', message: 'Origem não autorizada.' } });
      return sendJson(res, 204, undefined, {
        'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, If-Match, X-Api-Key',
        'Access-Control-Max-Age': '600',
      });
    }

    try {
      const isApi = url.pathname.startsWith(apiPrefix);
      if (isApi) {
        const client = (trustProxy && String(req.headers['x-forwarded-for'] ?? '').split(',')[0].trim()) || req.socket.remoteAddress || 'local';
        const verdict = limiter.check(client);
        res.extraHeaders['X-RateLimit-Remaining'] = String(verdict.remaining);
        if (!verdict.ok) {
          throw new HttpError(429, 'rate_limited', 'Muitas requisições. Aguarde um pouco.', { retryAfter: verdict.retryAfter });
        }
        const found = router.match(req.method, url.pathname);
        if (!found) throw new HttpError(404, 'not_found', 'Rota não encontrada.');
        if (found.allowed) {
          res.extraHeaders.Allow = found.allowed.join(', ');
          throw new HttpError(405, 'method_not_allowed', `Método ${req.method} não permitido nesta rota.`);
        }
        await found.route.handler({ req, res, url, params: found.params, query: url.searchParams, client });
        return undefined;
      }
      if (fallback && (await fallback(req, res, url))) return undefined;
      if (await serveStatic(req, res, staticDir, url.pathname)) return undefined;
      return sendText(res, 404, 'Não encontrado', 'text/plain; charset=utf-8');
    } catch (error) {
      if (error instanceof HttpError) {
        if (error.status === 429 && error.details?.retryAfter) res.extraHeaders['Retry-After'] = String(error.details.retryAfter);
        const body = { error: { code: error.code, message: error.message } };
        if (error.details && error.status !== 429) body.error.details = error.details;
        return sendJson(res, error.status, body);
      }
      console.error('Erro inesperado:', error);
      if (!res.headersSent) return sendJson(res, 500, { error: { code: 'internal', message: 'Erro interno.' } });
      res.end();
      return undefined;
    }
  });

  const close = server.close.bind(server);
  server.close = (callback) => {
    server.closeAllConnections?.();
    return close(callback);
  };
  return server;
}

/** Carrega um .env simples (CHAVE=valor) sem sobrescrever variáveis já definidas. */
export async function loadEnvFile(file) {
  let text;
  try {
    text = await readFile(file, 'utf8');
  } catch {
    return;
  }
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*([A-Z_][A-Z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2');
  }
}

/** Inteiro de query string dentro de um intervalo, com valor padrão. */
export function intParam(query, name, { min = 1, max = 100, fallback }) {
  const raw = query.get(name);
  if (raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new HttpError(400, 'invalid_parameter', `"${name}" deve ser um inteiro entre ${min} e ${max}.`, { parameter: name });
  }
  return n;
}

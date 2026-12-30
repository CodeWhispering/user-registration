/**
 * Primitivas de segurança usando apenas node:crypto.
 * Origem: login-validation (#12 do portfólio). Aqui as sessões saíram da memória e foram para o SQLite (accounts.js).
 */
import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(scrypt);

/** Parâmetros do scrypt (custo ~16 MiB de memória por hash). Ficam gravados com o hash. */
export const SCRYPT = { N: 2 ** 14, r: 8, p: 1, keylen: 64 };

/** Gera "scrypt$N$r$p$salt$hash" (base64). Salt aleatório de 16 bytes por senha. */
export async function hashPassword(password, params = SCRYPT) {
  const salt = randomBytes(16);
  const key = await scryptAsync(password, salt, params.keylen, { N: params.N, r: params.r, p: params.p, maxmem: 64 * 1024 * 1024 });
  return ['scrypt', params.N, params.r, params.p, salt.toString('base64'), key.toString('base64')].join('$');
}

/** Compara em tempo constante para não vazar informação pelo tempo de resposta. */
export async function verifyPassword(password, stored) {
  const [algorithm, N, r, p, saltB64, keyB64] = String(stored).split('$');
  if (algorithm !== 'scrypt') return false;
  const expected = Buffer.from(keyB64, 'base64');
  const actual = await scryptAsync(password, Buffer.from(saltB64, 'base64'), expected.length, {
    N: Number(N),
    r: Number(r),
    p: Number(p),
    maxmem: 64 * 1024 * 1024,
  });
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

/**
 * Limita tentativas de login por chave (IP + e-mail): após `max` falhas dentro de `windowMs`,
 * bloqueia por `lockMs`. Login bem-sucedido zera o contador.
 */
export function createRateLimiter({ max = 5, windowMs = 15 * 60 * 1000, lockMs = 15 * 60 * 1000, now = () => Date.now() } = {}) {
  const entries = new Map();
  return {
    /** Segundos restantes de bloqueio (0 se liberado). */
    retryAfter(key) {
      const entry = entries.get(key);
      if (!entry?.lockedUntil) return 0;
      const remaining = entry.lockedUntil - now();
      if (remaining <= 0) {
        entries.delete(key);
        return 0;
      }
      return Math.ceil(remaining / 1000);
    },
    fail(key) {
      const time = now();
      const entry = entries.get(key);
      const fresh = !entry || time - entry.firstAt > windowMs;
      const next = fresh ? { count: 1, firstAt: time, lockedUntil: null } : { ...entry, count: entry.count + 1 };
      if (next.count >= max) next.lockedUntil = time + lockMs;
      entries.set(key, next);
      return { remaining: Math.max(0, max - next.count), locked: Boolean(next.lockedUntil) };
    },
    reset(key) {
      entries.delete(key);
    },
  };
}

/** Lê os cookies de um cabeçalho Cookie. */
export function parseCookies(header = '') {
  const cookies = {};
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index < 1) continue;
    const name = part.slice(0, index).trim();
    try {
      cookies[name] = decodeURIComponent(part.slice(index + 1).trim());
    } catch {
      // Valor malformado: ignorado.
    }
  }
  return cookies;
}

export function sessionCookie(name, value, { maxAge, secure }) {
  const parts = [`${name}=${value}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${maxAge}`];
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

/** Token aleatório para links e sessões (256 bits, base64url) e o hash que vai para o banco. */
export function newToken() {
  const token = randomBytes(32).toString('base64url');
  return { token, hash: hashToken(token) };
}

/** SHA-256 do token: o banco guarda só o hash, então um vazamento do banco não entrega links válidos. */
export function hashToken(token) {
  return createHash('sha256').update(String(token)).digest();
}

import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { HttpError, createHttpServer, createRateLimiter, createRouter, intParam, readJson, sendJson } from '../server/http.js';

// Testes da infraestrutura HTTP compartilhada (server/http.js).
const listen = (server) => new Promise((r) => server.listen(0, '127.0.0.1', () => r(`http://127.0.0.1:${server.address().port}`)));

describe('infraestrutura HTTP', () => {
  const staticDir = mkdtempSync(join(tmpdir(), 'kit-'));
  mkdirSync(join(staticDir, 'assets'));
  writeFileSync(join(staticDir, 'index.html'), '<!doctype html><title>ok</title>');
  writeFileSync(join(staticDir, 'assets', 'a.js'), '1');

  const router = createRouter()
    .get('/api/items/:id', ({ res, params, query }) => sendJson(res, 200, { id: params.id, n: intParam(query, 'n', { min: 1, max: 5, fallback: 1 }) }))
    .post('/api/items', async ({ req, res }) => sendJson(res, 201, await readJson(req, { limit: 64 })))
    .get('/api/boom', () => {
      throw new Error('falha');
    })
    .get('/api/teapot', () => {
      throw new HttpError(418, 'teapot', 'Sou um bule.', { field: 'x' });
    });
  const server = createHttpServer({ router, staticDir, corsOrigins: ['https://site.exemplo'], rateLimit: { limit: 1000, windowMs: 60_000 } });
  let base;
  beforeAll(async () => (base = await listen(server)));
  afterAll(() => new Promise((r) => server.close(r)));

  it('roteia com parâmetros e valida inteiros', async () => {
    expect(await (await fetch(`${base}/api/items/a%20b?n=3`)).json()).toEqual({ id: 'a b', n: 3 });
    const bad = await fetch(`${base}/api/items/1?n=9`);
    expect(bad.status).toBe(400);
    expect((await bad.json()).error.code).toBe('invalid_parameter');
  });

  it('404, 405 com Allow e erros padronizados', async () => {
    expect((await fetch(`${base}/api/nada`)).status).toBe(404);
    const r = await fetch(`${base}/api/items/1`, { method: 'DELETE' });
    expect(r.status).toBe(405);
    expect(r.headers.get('allow')).toBe('GET');
    const t = await fetch(`${base}/api/teapot`);
    expect(await t.json()).toEqual({ error: { code: 'teapot', message: 'Sou um bule.', details: { field: 'x' } } });
    const boom = await fetch(`${base}/api/boom`);
    expect(boom.status).toBe(500);
    expect((await boom.json()).error.code).toBe('internal');
  });

  it('lê JSON com tipo, formato e limite', async () => {
    const post = (body, type = 'application/json') => fetch(`${base}/api/items`, { method: 'POST', headers: { 'Content-Type': type }, body });
    expect((await post('{"a":1}')).status).toBe(201);
    expect((await post('a=1', 'application/x-www-form-urlencoded')).status).toBe(415);
    expect((await post('{oops')).status).toBe(400);
    expect((await post('[1]')).status).toBe(400);
    expect((await post('')).status).toBe(400);
    expect((await post(JSON.stringify({ a: 'x'.repeat(100) }))).status).toBe(413);
  });

  it('CORS só para origens liberadas', async () => {
    const ok = await fetch(`${base}/api/items/1`, { headers: { Origin: 'https://site.exemplo' } });
    expect(ok.headers.get('access-control-allow-origin')).toBe('https://site.exemplo');
    const other = await fetch(`${base}/api/items/1`, { headers: { Origin: 'https://outro.exemplo' } });
    expect(other.headers.get('access-control-allow-origin')).toBeNull();
    const pre = await fetch(`${base}/api/items`, { method: 'OPTIONS', headers: { Origin: 'https://site.exemplo' } });
    expect(pre.status).toBe(204);
    expect(pre.headers.get('access-control-allow-methods')).toContain('POST');
    expect((await fetch(`${base}/api/items`, { method: 'OPTIONS', headers: { Origin: 'https://outro.exemplo' } })).status).toBe(403);
  });

  it('serve o build com cabeçalhos de segurança e bloqueia path traversal', async () => {
    const home = await fetch(`${base}/`);
    expect(await home.text()).toContain('ok');
    expect(home.headers.get('content-security-policy')).toContain("default-src 'self'");
    expect(home.headers.get('x-content-type-options')).toBe('nosniff');
    expect((await fetch(`${base}/assets/a.js`)).headers.get('cache-control')).toContain('immutable');
    expect((await fetch(`${base}/..%2f..%2fetc%2fpasswd`)).status).toBe(404);
  });

  it('limita requisições com Retry-After', async () => {
    const s = createHttpServer({ router: createRouter().get('/api/x', ({ res }) => sendJson(res, 200, {})), rateLimit: { limit: 2, windowMs: 60_000 } });
    const b = await listen(s);
    const codes = [];
    let last;
    for (let i = 0; i < 3; i += 1) {
      last = await fetch(`${b}/api/x`);
      codes.push(last.status);
    }
    expect(codes).toEqual([200, 200, 429]);
    expect(Number(last.headers.get('retry-after'))).toBeGreaterThan(0);
    await new Promise((r) => s.close(r));
  });

  it('janela deslizante libera depois do prazo', () => {
    let t = 0;
    const l = createRateLimiter({ limit: 1, windowMs: 1000, now: () => t });
    expect(l.check('a').ok).toBe(true);
    expect(l.check('a').ok).toBe(false);
    t = 1001;
    expect(l.check('a').ok).toBe(true);
  });
});

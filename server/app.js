/**
 * API do Crachá: cadastro, confirmação de e-mail, sessão, senha, e-mail, sessões e administração.
 * Sessão em cookie HttpOnly + SameSite=Strict; corpos só em application/json (proteção contra CSRF).
 */
import { HttpError, createHttpServer, createRateLimiter, createRouter, intParam, readJson, sendJson } from './http.js';
import { STATUSES } from './accounts.js';
import { openApiSpec } from './openapi.js';
import { parseCookies, sessionCookie } from './security.js';

export const COOKIE = 'cracha_sessao';
const MAX_AGE = 30 * 24 * 60 * 60;

function parseId(raw) {
  if (!/^\d{1,9}$/.test(String(raw))) throw new HttpError(400, 'invalid_id', 'O id deve ser um número inteiro.');
  return Number(raw);
}

/**
 * @param {object} o
 * @param {ReturnType<import('./accounts.js').createAccounts>} o.accounts
 * @param {string} o.mailMode outbox | smtp | console
 * @param {boolean} [o.secureCookies] cookie só por HTTPS
 * @param {{ limit: number, windowMs: number }} [o.emailLimit] limite por IP das rotas que disparam e-mail
 */
export function createRegistrationServer({ accounts, mailMode, secureCookies = false, staticDir = null, corsOrigins = [], rateLimit, emailLimit = { limit: 10, windowMs: 10 * 60_000 }, trustProxy = false, now }) {
  const emailLimiter = createRateLimiter({ ...emailLimit, now: now ? () => now().getTime() : undefined });
  const devOutbox = mailMode !== 'smtp';
  const setCookie = (token) => ({ 'Set-Cookie': sessionCookie(COOKIE, token, { maxAge: MAX_AGE, secure: secureCookies }) });
  const clearCookie = () => ({ 'Set-Cookie': sessionCookie(COOKIE, '', { maxAge: 0, secure: secureCookies }) });
  const context = ({ req, client }) => ({ ip: client, userAgent: req.headers['user-agent'] ?? '' });
  const sessionToken = (req) => parseCookies(req.headers.cookie ?? '')[COOKIE];

  const limitEmails = (client) => {
    const verdict = emailLimiter.check(client);
    if (!verdict.ok) throw new HttpError(429, 'rate_limited', 'Muitos pedidos de e-mail. Aguarde alguns minutos.', { retryAfter: verdict.retryAfter });
  };

  /** Exige sessão válida. */
  const auth = (handler) => async (ctx) => {
    const session = accounts.authenticate(sessionToken(ctx.req));
    if (!session) {
      ctx.res.extraHeaders['Set-Cookie'] = clearCookie()['Set-Cookie'];
      throw new HttpError(401, 'not_authenticated', 'Entre na sua conta para continuar.');
    }
    return handler({ ...ctx, auth: session });
  };
  const adminOnly = (handler) =>
    auth(async (ctx) => {
      if (ctx.auth.user.role !== 'admin') throw new HttpError(403, 'forbidden', 'Só administradores podem fazer isso.');
      return handler(ctx);
    });

  const router = createRouter()
    .get('/api/health', ({ res }) => sendJson(res, 200, { status: 'ok', mailMode, devOutbox }))
    .get('/api/openapi.json', ({ res }) => sendJson(res, 200, openApiSpec, { 'Cache-Control': 'public, max-age=3600' }))

    // ------------------------------------------------------------ sem sessão
    .post('/api/register', async (ctx) => {
      limitEmails(ctx.client);
      sendJson(ctx.res, 202, await accounts.register(await readJson(ctx.req), context(ctx)));
    })
    .post('/api/verify/resend', async (ctx) => {
      limitEmails(ctx.client);
      sendJson(ctx.res, 202, accounts.resendVerification(await readJson(ctx.req)));
    })
    .post('/api/links/inspect', async ({ req, res }) => {
      const { token, purpose } = await readJson(req);
      if (!['verify', 'reset', 'email_change'].includes(purpose)) throw new HttpError(422, 'validation_failed', 'Confira os campos destacados.', { purpose: 'Use verify, reset ou email_change.' });
      sendJson(res, 200, accounts.describeToken(token, purpose));
    })
    .post('/api/verify', async (ctx) => {
      const { user, session } = await accounts.verifyEmail(await readJson(ctx.req), context(ctx));
      sendJson(ctx.res, 200, { user }, setCookie(session));
    })
    .post('/api/login', async (ctx) => {
      const { user, session } = await accounts.login(await readJson(ctx.req), context(ctx));
      sendJson(ctx.res, 200, { user }, setCookie(session));
    })
    .post('/api/logout', async ({ req, res }) => {
      accounts.logout(sessionToken(req));
      sendJson(res, 204, undefined, clearCookie());
    })
    .post('/api/password/forgot', async (ctx) => {
      limitEmails(ctx.client);
      sendJson(ctx.res, 202, accounts.forgotPassword(await readJson(ctx.req)));
    })
    .post('/api/password/reset', async (ctx) => {
      const { user, session } = await accounts.resetPassword(await readJson(ctx.req), context(ctx));
      sendJson(ctx.res, 200, { user }, setCookie(session));
    })
    .post('/api/email/confirm', async (ctx) => {
      const { token } = await readJson(ctx.req);
      sendJson(ctx.res, 200, accounts.confirmEmailChange(token, context(ctx)));
    })

    // ------------------------------------------------------------ conta
    .get(
      '/api/me',
      auth(({ res, auth: a }) => sendJson(res, 200, { user: a.user })),
    )
    .patch(
      '/api/me',
      auth(async ({ req, res, auth: a }) => sendJson(res, 200, { user: accounts.updateProfile(a, await readJson(req)) })),
    )
    .post(
      '/api/me/password',
      auth(async (ctx) => sendJson(ctx.res, 200, await accounts.changePassword(ctx.auth, await readJson(ctx.req), context(ctx)))),
    )
    .post(
      '/api/me/email',
      auth(async (ctx) => {
        limitEmails(ctx.client);
        sendJson(ctx.res, 202, await accounts.requestEmailChange(ctx.auth, await readJson(ctx.req), context(ctx)));
      }),
    )
    .delete(
      '/api/me/email',
      auth(({ res, auth: a }) => sendJson(res, 200, { user: accounts.cancelEmailChange(a) })),
    )
    .post(
      '/api/me/delete',
      auth(async (ctx) => {
        await accounts.deleteAccount(ctx.auth, await readJson(ctx.req), context(ctx));
        sendJson(ctx.res, 204, undefined, clearCookie());
      }),
    )
    .get(
      '/api/me/sessions',
      auth(({ res, auth: a }) => sendJson(res, 200, { items: accounts.listSessions(a) })),
    )
    .delete(
      '/api/me/sessions/:id',
      auth((ctx) => {
        accounts.revokeSession(ctx.auth, parseId(ctx.params.id), context(ctx));
        ctx.res.writeHead(204).end();
      }),
    )
    .post(
      '/api/me/sessions/revoke-others',
      auth((ctx) => sendJson(ctx.res, 200, accounts.revokeOtherSessions(ctx.auth, context(ctx)))),
    )
    .get(
      '/api/me/activity',
      auth(({ res, auth: a }) => sendJson(res, 200, { items: accounts.activity(a) })),
    )

    // ------------------------------------------------------------ administração
    .get(
      '/api/admin/users',
      adminOnly(({ res, query }) => {
        const status = query.get('status') || undefined;
        if (status && !STATUSES.includes(status)) throw new HttpError(400, 'invalid_parameter', `"status" deve ser um de: ${STATUSES.join(', ')}.`, { parameter: 'status' });
        const q = (query.get('q') ?? '').trim();
        if (q.length > 100) throw new HttpError(400, 'invalid_parameter', '"q" pode ter no máximo 100 caracteres.', { parameter: 'q' });
        sendJson(res, 200, accounts.listUsers({ q, status, page: intParam(query, 'page', { min: 1, max: 10_000, fallback: 1 }), pageSize: intParam(query, 'pageSize', { min: 1, max: 100, fallback: 20 }) }));
      }),
    )
    .patch(
      '/api/admin/users/:id',
      adminOnly(async (ctx) => sendJson(ctx.res, 200, { user: accounts.adminUpdateUser(ctx.auth, parseId(ctx.params.id), await readJson(ctx.req), context(ctx)) })),
    )
    .post(
      '/api/admin/users/:id/resend',
      adminOnly(({ res, params }) => sendJson(res, 202, accounts.adminResendVerification(parseId(params.id)))),
    );

  // Caixa de saída: só sem SMTP (desenvolvimento). Em produção, as mensagens vão para o e-mail de verdade.
  if (devOutbox) {
    router
      .get('/api/dev/outbox', ({ res }) => sendJson(res, 200, { items: accounts.outbox.list() }))
      .delete('/api/dev/outbox', ({ res }) => {
        accounts.outbox.clear();
        res.writeHead(204).end();
      });
  }

  return createHttpServer({ router, staticDir, corsOrigins, rateLimit, trustProxy, now: now ? () => now().getTime() : undefined });
}

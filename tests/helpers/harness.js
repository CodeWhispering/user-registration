/**
 * Sobe o Crachá de verdade (SQLite em memória, relógio controlado) e oferece um cliente HTTP
 * com "navegadores" separados (cada um com seu cookie e User-Agent).
 */
import { createAccounts } from '../../server/accounts.js';
import { createRegistrationServer } from '../../server/app.js';
import { createMailer, templates } from '../../server/mail.js';

export const BASE = 'http://cracha.test';
export const FAST_SCRYPT = { N: 2 ** 10, r: 8, p: 1, keylen: 64 }; // só nos testes: mais rápido

export async function startApp({ mailMode = 'outbox', smtp, emailLimit, adminEmail = 'admin@cracha.test', start = '2026-12-03T13:00:00Z' } = {}) {
  const clock = { now: new Date(start) };
  const now = () => clock.now;
  const accounts = createAccounts({ file: ':memory:', baseUrl: BASE, mail: templates('Crachá'), adminEmail, now, scrypt: FAST_SCRYPT });
  const mailer = createMailer({ mode: mailMode, smtp, from: { name: 'Crachá', address: 'nao-responda@cracha.test' }, outbox: accounts.outbox, log: () => {} });
  accounts.setMailer(mailer);
  const server = createRegistrationServer({ accounts, mailMode, now, rateLimit: { limit: 10_000, windowMs: 60_000 }, emailLimit: emailLimit ?? { limit: 1000, windowMs: 60_000 } });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;

  /** Um "navegador": guarda o cookie de sessão entre as chamadas. */
  function browser(userAgent = 'Mozilla/5.0 (Windows NT 10.0) Chrome/140') {
    let cookie = '';
    return {
      get cookie() {
        return cookie;
      },
      async call(method, path, body) {
        const headers = { 'User-Agent': userAgent };
        if (cookie) headers.Cookie = cookie;
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        const res = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
        const set = res.headers.get('set-cookie');
        if (set) {
          const [pair] = set.split(';');
          cookie = pair.endsWith('=') ? '' : pair;
        }
        const text = await res.text();
        return { status: res.status, headers: res.headers, body: text ? JSON.parse(text) : null, setCookie: set };
      },
    };
  }

  /** Último e-mail para um endereço (e o token do link, se houver). */
  function lastMail(to, purpose) {
    const m = accounts.outbox.list(500).find((x) => x.to === to && (!purpose || x.purpose === purpose));
    if (!m) return null;
    const token = /#(?:verificar|redefinir|confirmar-email)=([A-Za-z0-9_-]+)/.exec(m.text ?? '')?.[1] ?? null;
    return { ...m, token };
  }
  const mails = (to) => accounts.outbox.list(500).filter((x) => !to || x.to === to);

  /** Cadastra e confirma, devolvendo o navegador já logado. */
  async function signUp(email, { name = 'Pessoa Teste', password = 'cavalo-bateria-grampo', ua } = {}) {
    const b = browser(ua);
    await b.call('POST', '/api/register', { name, email, password, acceptTerms: true });
    const { token } = lastMail(email, 'verify');
    const r = await b.call('POST', '/api/verify', { token, password });
    if (r.status !== 200) throw new Error(`verify falhou: ${JSON.stringify(r.body)}`);
    return b;
  }

  return {
    accounts,
    mailer,
    server,
    base,
    clock,
    advance(ms) {
      clock.now = new Date(clock.now.getTime() + ms);
    },
    browser,
    lastMail,
    mails,
    signUp,
    close: () => new Promise((r) => server.close(r)),
  };
}

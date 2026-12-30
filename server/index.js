/**
 * Inicia o Crachá. Variáveis (veja .env.example): PORT, HOST, BASE_URL, DATABASE_FILE,
 * ADMIN_EMAIL, MAIL_MODE, MAIL_FROM, MAIL_FROM_NAME, SMTP_*, SECURE_COOKIES, TIME_ZONE,
 * CORS_ORIGINS, RATE_LIMIT, TRUST_PROXY.
 */
import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// O módulo node:sqlite ainda é marcado como experimental no Node 22: esconde só esse aviso.
const emitWarning = process.emitWarning;
process.emitWarning = (warning, ...args) => (String(warning).includes('SQLite') ? undefined : emitWarning.call(process, warning, ...args));

const { loadEnvFile } = await import('./http.js');
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
await loadEnvFile(resolve(root, '.env'));

const { createAccounts } = await import('./accounts.js');
const { createMailer, templates, MAIL_MODES } = await import('./mail.js');
const { createRegistrationServer } = await import('./app.js');

const env = process.env;
const port = Number(env.PORT || 3010);
const host = env.HOST || '127.0.0.1';
// Padrão: em `npm run dev` a página está no Vite (5173); em `npm start`, neste mesmo servidor.
const baseUrl = (env.BASE_URL || (env.SERVE_STATIC === 'false' ? 'http://localhost:5173' : `http://localhost:${port}`)).replace(/\/+$/, '');
const mailMode = env.MAIL_MODE || 'outbox';
const appName = env.APP_NAME || 'Crachá';
const fail = (message) => {
  console.error(message);
  process.exit(1);
};

if (!MAIL_MODES.includes(mailMode)) fail(`MAIL_MODE deve ser ${MAIL_MODES.join(', ')}.`);
if (!/^https?:\/\/[^/]+/.test(baseUrl)) fail('BASE_URL deve ser um endereço http(s), como https://meusite.com.br');
const from = { name: env.MAIL_FROM_NAME || appName, address: env.MAIL_FROM || 'nao-responda@localhost.localdomain' };
const smtp = {
  host: env.SMTP_HOST,
  port: Number(env.SMTP_PORT || 587),
  secure: env.SMTP_SECURE === 'true',
  user: env.SMTP_USER || '',
  pass: env.SMTP_PASS || '',
  name: env.SMTP_HELO || 'localhost',
};
if (mailMode === 'smtp') {
  if (!smtp.host) fail('MAIL_MODE=smtp precisa de SMTP_HOST (e normalmente SMTP_USER e SMTP_PASS).');
  if (!env.MAIL_FROM) fail('MAIL_MODE=smtp precisa de MAIL_FROM (o remetente, de um domínio que o seu SMTP aceita).');
}

const accounts = createAccounts({
  file: resolve(root, env.DATABASE_FILE || 'data/accounts.db'),
  baseUrl,
  mail: templates(appName),
  adminEmail: env.ADMIN_EMAIL || '',
  timeZone: env.TIME_ZONE || 'America/Sao_Paulo',
});
accounts.setMailer(createMailer({ mode: mailMode, smtp, from, outbox: accounts.outbox }));

const dist = resolve(root, 'dist');
const server = createRegistrationServer({
  accounts,
  mailMode,
  secureCookies: env.SECURE_COOKIES ? env.SECURE_COOKIES === 'true' : baseUrl.startsWith('https://'),
  staticDir: env.SERVE_STATIC !== 'false' && existsSync(dist) ? dist : null,
  corsOrigins: (env.CORS_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean),
  trustProxy: env.TRUST_PROXY === 'true',
  rateLimit: { limit: Number(env.RATE_LIMIT || 120), windowMs: 60_000 },
});

const cleanup = setInterval(() => accounts.cleanup(), 60 * 60 * 1000);
cleanup.unref();

server.listen(port, host, () => {
  console.log(`Crachá em http://${host === '0.0.0.0' ? 'localhost' : host}:${port} — links dos e-mails apontam para ${baseUrl}`);
  if (mailMode !== 'smtp') console.log(`E-mails: modo "${mailMode}" (nada é enviado de verdade; veja a caixa de saída na página). Para enviar, configure MAIL_MODE=smtp.`);
  if (!env.ADMIN_EMAIL) console.log('Dica: defina ADMIN_EMAIL para que essa conta vire administradora ao confirmar o e-mail.');
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () =>
    server.close(() => {
      accounts.close();
      process.exit(0);
    }),
  );
}

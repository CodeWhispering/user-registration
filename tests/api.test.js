import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { describeAgent, maskEmail } from '../server/accounts.js';
import { startFakeSmtp } from './helpers/fake-smtp.js';
import { BASE, startApp } from './helpers/harness.js';

const PW = 'cavalo-bateria-grampo';
const MIN = 60_000;

describe('cadastro e confirmação', () => {
  let app;
  beforeAll(async () => (app = await startApp()));
  afterAll(() => app.close());

  it('valida os campos', async () => {
    const r = await app.browser().call('POST', '/api/register', { name: 'A', email: 'ana@', password: 'ana12345', acceptTerms: false });
    expect(r.status).toBe(422);
    expect(r.body.error.details).toEqual({ name: 'Informe seu nome', email: 'E-mail inválido', password: 'Use pelo menos 10 caracteres', acceptTerms: 'É preciso aceitar os termos de uso.' });
    const weak = await app.browser().call('POST', '/api/register', { name: 'Ana', email: 'anasouza@x.com', password: 'anasouza-2026', acceptTerms: true });
    expect(weak.body.error.details.password).toBe('A senha não pode conter seu e-mail');
    expect(app.mails()).toHaveLength(0);
  });

  it('cria a conta pendente e manda o link (o banco guarda só o hash do token)', async () => {
    const r = await app.browser().call('POST', '/api/register', { name: '  Ana   Souza ', email: 'Ana.Souza@Exemplo.com.br', password: PW, acceptTerms: true });
    expect(r.status).toBe(202);
    expect(r.body).toEqual({ status: 'pending', email: 'ana.souza@exemplo.com.br' });
    const mail = app.lastMail('ana.souza@exemplo.com.br', 'verify');
    expect(mail.subject).toBe('Confirme seu e-mail — Crachá');
    expect(mail.text).toMatch(/^Olá, Ana!/);
    expect(mail.text).toContain(`Confirmar e-mail: ${BASE}/#verificar=${mail.token}`);
    expect(mail.text).toContain('vale por 24 horas');
    expect(mail.html).toContain(`href="${BASE}/#verificar=${mail.token}"`);
    const stored = app.accounts.db.prepare('SELECT token_hash FROM tokens').get().token_hash;
    expect(Buffer.from(stored).toString('base64url')).not.toBe(mail.token);
    expect(app.accounts.db.prepare('SELECT password_hash FROM users').get().password_hash).toMatch(/^scrypt\$1024\$8\$1\$/);
  });

  it('não entra antes de confirmar; senha errada conta tentativas', async () => {
    const b = app.browser();
    expect((await b.call('POST', '/api/login', { email: 'ana.souza@exemplo.com.br', password: 'errada-errada' })).body.error).toEqual({ code: 'invalid_credentials', message: 'E-mail ou senha incorretos.', details: { remaining: 4 } });
    const pending = await b.call('POST', '/api/login', { email: 'ana.souza@exemplo.com.br', password: PW });
    expect(pending.status).toBe(403);
    expect(pending.body.error.code).toBe('email_not_verified');
  });

  it('a página do link sabe a quem ele pertence', async () => {
    const { token } = app.lastMail('ana.souza@exemplo.com.br', 'verify');
    expect((await app.browser().call('POST', '/api/links/inspect', { token, purpose: 'verify' })).body).toEqual({ valid: true, email: 'an••••••a@exemplo.com.br', expiresAt: '2026-12-04T13:00:00.000Z' });
    expect((await app.browser().call('POST', '/api/links/inspect', { token: 'x'.repeat(43), purpose: 'verify' })).body).toEqual({ valid: false, reason: 'invalid' });
    expect(maskEmail('ab@x.com')).toBe('a@x.com');
  });

  it('confirma só com a senha do cadastro; o link vale uma vez', async () => {
    const { token } = app.lastMail('ana.souza@exemplo.com.br', 'verify');
    const b = app.browser();
    const wrong = await b.call('POST', '/api/verify', { token, password: 'outra-senha-qualquer' });
    expect(wrong.status).toBe(403);
    expect(wrong.body.error.code).toBe('wrong_password');
    const ok = await b.call('POST', '/api/verify', { token, password: PW });
    expect(ok.status).toBe(200);
    expect(ok.body.user).toMatchObject({ name: 'Ana Souza', status: 'active', role: 'user', emailVerifiedAt: '2026-12-03T13:00:00.000Z' });
    expect(ok.setCookie).toMatch(/^cracha_sessao=[\w-]{43}; Path=\/; HttpOnly; SameSite=Strict; Max-Age=2592000$/);
    expect((await b.call('GET', '/api/me')).body.user.email).toBe('ana.souza@exemplo.com.br');
    const again = await app.browser().call('POST', '/api/verify', { token, password: PW });
    expect(again.status).toBe(410);
    expect(again.body.error.code).toBe('used_token');
  });

  it('cadastrar de novo um e-mail já ativo não revela nada e avisa o dono (uma vez a cada 15 min)', async () => {
    const r = await app.browser().call('POST', '/api/register', { name: 'Intrusa', email: 'ana.souza@exemplo.com.br', password: 'outra-senha-forte', acceptTerms: true });
    expect(r.status).toBe(202);
    expect(r.body).toEqual({ status: 'pending', email: 'ana.souza@exemplo.com.br' });
    expect(app.lastMail('ana.souza@exemplo.com.br').purpose).toBe('already_registered');
    await app.browser().call('POST', '/api/register', { name: 'Intrusa', email: 'ana.souza@exemplo.com.br', password: 'outra-senha-forte', acceptTerms: true });
    expect(app.mails('ana.souza@exemplo.com.br').filter((m) => m.purpose === 'already_registered')).toHaveLength(1);
    expect((await app.browser().call('POST', '/api/login', { email: 'ana.souza@exemplo.com.br', password: PW })).status).toBe(200);
  });

  it('bloqueia o sequestro de conta pré-cadastrada', async () => {
    // Atacante cadastra o e-mail da vítima com uma senha que ele conhece
    await app.browser().call('POST', '/api/register', { name: 'Atacante', email: 'vitima@exemplo.com', password: 'senha-do-atacante', acceptTerms: true });
    const attackerLink = app.lastMail('vitima@exemplo.com', 'verify').token;
    app.advance(2 * MIN);
    // A vítima se cadastra depois: nome e senha dela substituem os do atacante, e chega um link novo
    await app.browser().call('POST', '/api/register', { name: 'Vítima', email: 'vitima@exemplo.com', password: 'girassol-azul-77', acceptTerms: true });
    const victimLink = app.lastMail('vitima@exemplo.com', 'verify').token;
    expect(victimLink).not.toBe(attackerLink);
    expect((await app.browser().call('POST', '/api/verify', { token: attackerLink, password: 'senha-do-atacante' })).status).toBe(410);
    // Mesmo que o atacante recadastre por cima, o link só ativa com a senha que quem clica conhece
    await app.browser().call('POST', '/api/register', { name: 'Atacante', email: 'vitima@exemplo.com', password: 'senha-do-atacante', acceptTerms: true });
    expect((await app.browser().call('POST', '/api/verify', { token: victimLink, password: 'girassol-azul-77' })).body.error.code).toBe('wrong_password');
    // A vítima recupera pelo "esqueci a senha", que também prova a posse do e-mail
    await app.browser().call('POST', '/api/password/forgot', { email: 'vitima@exemplo.com' });
    const reset = await app.browser().call('POST', '/api/password/reset', { token: app.lastMail('vitima@exemplo.com', 'reset').token, password: 'girassol-verde-88' });
    expect(reset.body.user).toMatchObject({ status: 'active', name: 'Atacante' });
    expect((await app.browser().call('POST', '/api/login', { email: 'vitima@exemplo.com', password: 'senha-do-atacante' })).status).toBe(401);
  });

  it('reenvio: no máximo um por minuto e resposta igual para quem não existe', async () => {
    await app.browser().call('POST', '/api/register', { name: 'Bia', email: 'bia@exemplo.com', password: PW, acceptTerms: true });
    const before = app.mails('bia@exemplo.com').length;
    expect((await app.browser().call('POST', '/api/verify/resend', { email: 'bia@exemplo.com' })).body).toEqual({ status: 'sent', waitSeconds: 60 });
    expect(app.mails('bia@exemplo.com')).toHaveLength(before);
    app.advance(61_000);
    await app.browser().call('POST', '/api/verify/resend', { email: 'bia@exemplo.com' });
    expect(app.mails('bia@exemplo.com')).toHaveLength(before + 1);
    expect((await app.browser().call('POST', '/api/verify/resend', { email: 'ninguem@exemplo.com' })).body).toEqual({ status: 'sent', waitSeconds: 60 });
    expect(app.mails('ninguem@exemplo.com')).toHaveLength(0);
  });

  it('link de confirmação expira em 24 h', async () => {
    app.advance(25 * 60 * MIN);
    const r = await app.browser().call('POST', '/api/verify', { token: app.lastMail('bia@exemplo.com', 'verify').token, password: PW });
    expect(r.status).toBe(410);
    expect(r.body.error.message).toBe('Este link expirou. Peça um novo.');
  });
});

describe('sessão, senha e e-mail', () => {
  let app;
  beforeAll(async () => (app = await startApp()));
  afterAll(() => app.close());

  it('bloqueia depois de 5 senhas erradas (por IP + e-mail)', async () => {
    await app.signUp('caio@exemplo.com');
    const b = app.browser();
    for (let i = 0; i < 4; i += 1) expect((await b.call('POST', '/api/login', { email: 'caio@exemplo.com', password: 'nao-e-essa-senha' })).status).toBe(401);
    const locked = await b.call('POST', '/api/login', { email: 'caio@exemplo.com', password: 'nao-e-essa-senha' });
    expect(locked.status).toBe(429);
    expect(locked.headers.get('retry-after')).toBe('900');
    expect((await b.call('POST', '/api/login', { email: 'caio@exemplo.com', password: PW })).status).toBe(429);
    app.advance(16 * MIN);
    expect((await b.call('POST', '/api/login', { email: 'caio@exemplo.com', password: PW })).status).toBe(200);
  });

  it('lista e encerra sessões de outros aparelhos', async () => {
    const pc = app.browser('Mozilla/5.0 (Windows NT 10.0) Chrome/140');
    const phone = app.browser('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Safari/604.1');
    await pc.call('POST', '/api/login', { email: 'caio@exemplo.com', password: PW });
    await phone.call('POST', '/api/login', { email: 'caio@exemplo.com', password: PW });
    const list = (await pc.call('GET', '/api/me/sessions')).body.items;
    expect(list.filter((s) => s.current)).toHaveLength(1);
    expect(list.map((s) => s.device)).toEqual(expect.arrayContaining(['Chrome no Windows', 'Safari no iPhone/iPad']));
    const phoneSession = list.find((s) => s.device === 'Safari no iPhone/iPad');
    expect((await pc.call('DELETE', `/api/me/sessions/${list.find((s) => s.current).id}`)).status).toBe(400);
    expect((await pc.call('DELETE', `/api/me/sessions/${phoneSession.id}`)).status).toBe(204);
    const kicked = await phone.call('GET', '/api/me');
    expect(kicked.status).toBe(401);
    expect(kicked.setCookie).toMatch(/^cracha_sessao=; .*Max-Age=0/);
    expect((await pc.call('POST', '/api/me/sessions/revoke-others')).body.closed).toBeGreaterThanOrEqual(1);
    expect((await pc.call('GET', '/api/me/sessions')).body.items).toHaveLength(1);
    expect(describeAgent('curl/8.5')).toBe('curl');
  });

  it('sessão expira depois de 7 dias sem uso; sair apaga o cookie', async () => {
    const b = app.browser();
    await b.call('POST', '/api/login', { email: 'caio@exemplo.com', password: PW });
    app.advance(6 * 24 * 60 * MIN);
    expect((await b.call('GET', '/api/me')).status).toBe(200);
    app.advance(6 * 24 * 60 * MIN);
    expect((await b.call('GET', '/api/me')).status).toBe(200); // usou no dia 6: a contagem recomeçou
    app.advance(8 * 24 * 60 * MIN);
    expect((await b.call('GET', '/api/me')).status).toBe(401);
    const other = app.browser();
    await other.call('POST', '/api/login', { email: 'caio@exemplo.com', password: PW });
    expect((await other.call('POST', '/api/logout')).setCookie).toMatch(/Max-Age=0/);
    expect((await other.call('GET', '/api/me')).status).toBe(401);
  });

  it('esqueci a senha: link de 30 min, erro de digitação não gasta o link, todas as sessões saem', async () => {
    const old = app.browser();
    await old.call('POST', '/api/login', { email: 'caio@exemplo.com', password: PW });
    expect((await app.browser().call('POST', '/api/password/forgot', { email: 'caio@exemplo.com' })).status).toBe(202);
    expect((await app.browser().call('POST', '/api/password/forgot', { email: 'ninguem@exemplo.com' })).body).toEqual({ status: 'sent' });
    const mail = app.lastMail('caio@exemplo.com', 'reset');
    expect(mail.text).toContain('vale por 30 minutos');
    const b = app.browser();
    const weak = await b.call('POST', '/api/password/reset', { token: mail.token, password: '1234567890' });
    expect(weak.status).toBe(422);
    const ok = await b.call('POST', '/api/password/reset', { token: mail.token, password: 'pedra-papel-tesoura' });
    expect(ok.status).toBe(200);
    expect((await b.call('GET', '/api/me')).status).toBe(200);
    expect((await old.call('GET', '/api/me')).status).toBe(401);
    expect(app.lastMail('caio@exemplo.com').purpose).toBe('password_changed');
    expect((await app.browser().call('POST', '/api/login', { email: 'caio@exemplo.com', password: PW })).status).toBe(401);
    app.advance(2 * MIN);
    await app.browser().call('POST', '/api/password/forgot', { email: 'caio@exemplo.com' });
    app.advance(31 * MIN);
    expect((await app.browser().call('POST', '/api/password/reset', { token: app.lastMail('caio@exemplo.com', 'reset').token, password: 'mais-uma-senha-nova' })).body.error.code).toBe('expired_token');
  });

  it('troca de senha confere a atual e encerra as outras sessões', async () => {
    const a = app.browser();
    const b = app.browser('Firefox/130 (X11; Linux)');
    await a.call('POST', '/api/login', { email: 'caio@exemplo.com', password: 'pedra-papel-tesoura' });
    await b.call('POST', '/api/login', { email: 'caio@exemplo.com', password: 'pedra-papel-tesoura' });
    const wrong = await a.call('POST', '/api/me/password', { currentPassword: 'chute-errado-1', newPassword: 'troquei-a-senha-agora' });
    expect(wrong.status).toBe(403);
    expect(wrong.body.error.details).toEqual({ password: 'Senha incorreta.', remaining: 4 });
    expect((await a.call('POST', '/api/me/password', { currentPassword: 'pedra-papel-tesoura', newPassword: 'pedra-papel-tesoura' })).body.error.details.newPassword).toBe('A nova senha precisa ser diferente da atual.');
    const ok = await a.call('POST', '/api/me/password', { currentPassword: 'pedra-papel-tesoura', newPassword: 'troquei-a-senha-agora' });
    expect(ok.body.otherSessionsClosed).toBeGreaterThanOrEqual(1);
    expect((await a.call('GET', '/api/me')).status).toBe(200);
    expect((await b.call('GET', '/api/me')).status).toBe(401);
    expect((await a.call('GET', '/api/me/activity')).body.items.map((x) => x.type).slice(0, 2)).toEqual(['password_changed', 'login']);
  });

  it('troca de e-mail: confirma no novo, avisa o antigo; e-mail de outra conta recebe só um aviso', async () => {
    const a = app.browser();
    await a.call('POST', '/api/login', { email: 'caio@exemplo.com', password: 'troquei-a-senha-agora' });
    expect((await a.call('POST', '/api/me/email', { newEmail: 'caio@exemplo.com', password: 'troquei-a-senha-agora' })).body.error.details.newEmail).toBe('Esse já é o seu e-mail.');
    const r = await a.call('POST', '/api/me/email', { newEmail: 'Caio.Novo@Exemplo.com', password: 'troquei-a-senha-agora' });
    expect(r.status).toBe(202);
    expect(r.body).toEqual({ pendingEmail: 'caio.novo@exemplo.com' });
    expect(app.lastMail('caio@exemplo.com').purpose).toBe('email_change_notice');
    const { token } = app.lastMail('caio.novo@exemplo.com', 'email_change');
    expect((await app.browser().call('POST', '/api/links/inspect', { token, purpose: 'email_change' })).body.email).toBe('ca••••••o@exemplo.com');
    const done = await app.browser().call('POST', '/api/email/confirm', { token });
    expect(done.body.user).toMatchObject({ email: 'caio.novo@exemplo.com', pendingEmail: null });
    expect((await app.browser().call('POST', '/api/login', { email: 'caio.novo@exemplo.com', password: 'troquei-a-senha-agora' })).status).toBe(200);

    await app.signUp('dani@exemplo.com');
    const taken = await a.call('POST', '/api/me/email', { newEmail: 'dani@exemplo.com', password: 'troquei-a-senha-agora' });
    expect(taken.status).toBe(202);
    expect(app.lastMail('dani@exemplo.com').purpose).toBe('email_taken');
    expect(app.lastMail('dani@exemplo.com', 'email_change')).toBeNull();
    expect((await a.call('DELETE', '/api/me/email')).body.user.pendingEmail).toBeNull();
  });

  it('nome, rotas protegidas e corpo só em JSON', async () => {
    const a = app.browser();
    await a.call('POST', '/api/login', { email: 'dani@exemplo.com', password: PW });
    expect((await a.call('PATCH', '/api/me', { name: '  Daniela  Lima ' })).body.user.name).toBe('Daniela Lima');
    expect((await a.call('PATCH', '/api/me', { name: 'D', role: 'admin' })).body.error.details).toEqual({ body: 'Campos desconhecidos: role.' });
    expect((await app.browser().call('GET', '/api/me')).status).toBe(401);
    const form = await fetch(`${app.base}/api/login`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'email=dani@exemplo.com&password=x' });
    expect(form.status).toBe(415);
  });

  it('exclusão pede EXCLUIR e a senha, e manda a despedida', async () => {
    const a = app.browser();
    await a.call('POST', '/api/login', { email: 'dani@exemplo.com', password: PW });
    expect((await a.call('POST', '/api/me/delete', { password: PW, confirm: 'sim' })).body.error.details).toEqual({ confirm: 'Digite EXCLUIR para confirmar.' });
    expect((await a.call('POST', '/api/me/delete', { password: 'errada-errada', confirm: 'EXCLUIR' })).status).toBe(403);
    expect((await a.call('POST', '/api/me/delete', { password: PW, confirm: 'EXCLUIR' })).status).toBe(204);
    expect(app.lastMail('dani@exemplo.com').purpose).toBe('account_deleted');
    expect((await a.call('GET', '/api/me')).status).toBe(401);
    expect((await app.browser().call('POST', '/api/login', { email: 'dani@exemplo.com', password: PW })).status).toBe(401);
  });
});

describe('administração', () => {
  let app;
  let admin;
  beforeAll(async () => {
    app = await startApp();
    admin = await app.signUp('admin@cracha.test', { name: 'Admin' });
    await app.signUp('edu@exemplo.com', { name: 'Eduardo' });
    await app.browser().call('POST', '/api/register', { name: 'Fernanda', email: 'fe@exemplo.com', password: PW, acceptTerms: true });
  });
  afterAll(() => app.close());

  it('ADMIN_EMAIL vira administrador ao confirmar; outros recebem 403', async () => {
    expect((await admin.call('GET', '/api/me')).body.user.role).toBe('admin');
    const edu = app.browser();
    await edu.call('POST', '/api/login', { email: 'edu@exemplo.com', password: PW });
    expect((await edu.call('GET', '/api/admin/users')).status).toBe(403);
  });

  it('lista com busca, filtro e contagem por situação', async () => {
    const all = (await admin.call('GET', '/api/admin/users')).body;
    expect(all).toMatchObject({ total: 3, counts: { pending: 1, active: 2, disabled: 0 } });
    expect((await admin.call('GET', '/api/admin/users?status=pending')).body.items.map((u) => u.email)).toEqual(['fe@exemplo.com']);
    expect((await admin.call('GET', '/api/admin/users?q=EDU')).body.items.map((u) => u.name)).toEqual(['Eduardo']);
    expect((await admin.call('GET', '/api/admin/users?status=sumido')).status).toBe(400);
  });

  it('desativar encerra as sessões e bloqueia o login; reativar devolve o acesso', async () => {
    const edu = app.browser();
    await edu.call('POST', '/api/login', { email: 'edu@exemplo.com', password: PW });
    const id = (await admin.call('GET', '/api/admin/users?q=edu')).body.items[0].id;
    expect((await admin.call('PATCH', `/api/admin/users/${id}`, { status: 'disabled' })).body.user.status).toBe('disabled');
    expect((await edu.call('GET', '/api/me')).status).toBe(401);
    expect((await edu.call('POST', '/api/login', { email: 'edu@exemplo.com', password: PW })).body.error.code).toBe('account_disabled');
    await admin.call('PATCH', `/api/admin/users/${id}`, { status: 'active', role: 'admin' });
    expect((await edu.call('POST', '/api/login', { email: 'edu@exemplo.com', password: PW })).body.user.role).toBe('admin');
  });

  it('protege a própria conta, pendentes e o último administrador', async () => {
    const me = (await admin.call('GET', '/api/me')).body.user;
    expect((await admin.call('PATCH', `/api/admin/users/${me.id}`, { role: 'user' })).status).toBe(409);
    const fe = (await admin.call('GET', '/api/admin/users?q=fe@')).body.items[0];
    expect((await admin.call('PATCH', `/api/admin/users/${fe.id}`, { status: 'active' })).body.error.code).toBe('not_verified');
    app.advance(2 * MIN);
    expect((await admin.call('POST', `/api/admin/users/${fe.id}/resend`)).status).toBe(202);
    expect((await admin.call('POST', `/api/admin/users/${fe.id}/resend`)).status).toBe(429);
    const edu = (await admin.call('GET', '/api/admin/users?q=edu')).body.items[0];
    await admin.call('PATCH', `/api/admin/users/${edu.id}`, { role: 'user' });
    expect((await admin.call('POST', '/api/me/delete', { password: PW, confirm: 'EXCLUIR' })).body.error.code).toBe('last_admin');
  });
});

describe('e-mail de verdade (SMTP) e limites', () => {
  let app;
  let smtp;
  afterEach(async () => {
    await app?.close();
    await smtp?.close();
  });

  it('com MAIL_MODE=smtp envia pelo servidor, não guarda o corpo e desliga a caixa de saída', async () => {
    smtp = await startFakeSmtp({ mode: 'plain', auth: null });
    app = await startApp({ mailMode: 'smtp', smtp: { host: '127.0.0.1', port: smtp.port } });
    await app.browser().call('POST', '/api/register', { name: 'Gabi', email: 'gabi@exemplo.com', password: PW, acceptTerms: true });
    await app.mailer.idle();
    expect(smtp.messages).toHaveLength(1);
    expect(smtp.messages[0]).toMatchObject({ from: 'nao-responda@cracha.test', to: ['gabi@exemplo.com'] });
    expect(smtp.messages[0].data).toContain('Subject: =?UTF-8?B?Q29uZmlybWUgc2V1IGUtbWFpbCDigJQgQ3JhY2jDoQ==?=');
    const [row] = app.accounts.outbox.list();
    expect(row).toMatchObject({ to: 'gabi@exemplo.com', status: 'sent', text: null, html: null });
    expect((await app.browser().call('GET', '/api/dev/outbox')).status).toBe(404);
    expect((await app.browser().call('GET', '/api/health')).body).toEqual({ status: 'ok', mailMode: 'smtp', devOutbox: false });
  });

  it('falha no SMTP fica registrada e não derruba o cadastro', async () => {
    smtp = await startFakeSmtp({ mode: 'plain', auth: null, rejectRcpt: true });
    app = await startApp({ mailMode: 'smtp', smtp: { host: '127.0.0.1', port: smtp.port } });
    expect((await app.browser().call('POST', '/api/register', { name: 'Hugo', email: 'hugo@exemplo.com', password: PW, acceptTerms: true })).status).toBe(202);
    await app.mailer.idle();
    expect(app.accounts.outbox.list()[0]).toMatchObject({ status: 'failed', error: expect.stringContaining('550') });
  });

  it('limita pedidos de e-mail por IP', async () => {
    app = await startApp({ emailLimit: { limit: 3, windowMs: 10 * MIN } });
    const b = app.browser();
    for (let i = 0; i < 3; i += 1) expect((await b.call('POST', '/api/password/forgot', { email: `x${i}@exemplo.com` })).status).toBe(202);
    const r = await b.call('POST', '/api/password/forgot', { email: 'x9@exemplo.com' });
    expect(r.status).toBe(429);
    expect(r.headers.get('retry-after')).toBe('600');
  });

  it('caixa de saída de desenvolvimento lista e esvazia; OpenAPI', async () => {
    app = await startApp();
    await app.browser().call('POST', '/api/register', { name: 'Íris', email: 'iris@exemplo.com', password: PW, acceptTerms: true });
    const box = (await app.browser().call('GET', '/api/dev/outbox')).body.items;
    expect(box[0]).toMatchObject({ purpose: 'verify', to: 'iris@exemplo.com', status: 'stored', subject: 'Confirme seu e-mail — Crachá' });
    expect((await app.browser().call('DELETE', '/api/dev/outbox')).status).toBe(204);
    expect((await app.browser().call('GET', '/api/dev/outbox')).body.items).toEqual([]);
    const spec = (await app.browser().call('GET', '/api/openapi.json')).body;
    expect(spec.openapi).toBe('3.1.0');
    expect(Object.keys(spec.paths)).toContain('/api/verify');
  });
});

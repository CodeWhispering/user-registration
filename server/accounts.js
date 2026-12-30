/**
 * Ciclo de vida da conta, com SQLite (node:sqlite).
 *
 * - Links de e-mail (confirmar cadastro, redefinir senha, trocar e-mail) usam tokens de
 *   256 bits de uso único; o banco guarda só o SHA-256 deles.
 * - Sessões também ficam no banco (hash do token), com expiração por inatividade e absoluta,
 *   e podem ser listadas e encerradas pela própria pessoa.
 * - Respostas de cadastro, reenvio e "esqueci a senha" são iguais exista ou não a conta, e a
 *   senha é sempre processada pelo scrypt, para o tempo de resposta não denunciar e-mails.
 */
import { openDatabase, transaction } from './db.js';
import { HttpError } from './http.js';
import { createRateLimiter, hashPassword, hashToken, newToken, verifyPassword } from './security.js';
import { NAME_MAX, normalizeEmail, validateEmail, validateLogin, validateName, validatePassword, validateRegistration } from './shared/validation.js';

export const TTL = {
  verifyMs: 24 * 60 * 60 * 1000,
  resetMs: 30 * 60 * 1000,
  emailChangeMs: 24 * 60 * 60 * 1000,
  sessionIdleMs: 7 * 24 * 60 * 60 * 1000,
  sessionMaxMs: 30 * 24 * 60 * 60 * 1000,
  resendGapMs: 60 * 1000,
  noticeGapMs: 15 * 60 * 1000,
};

export const STATUSES = ['pending', 'active', 'disabled'];
export const ROLES = ['user', 'admin'];

const MIGRATIONS = [
  `CREATE TABLE users (
     id INTEGER PRIMARY KEY,
     name TEXT NOT NULL,
     email TEXT NOT NULL UNIQUE,
     password_hash TEXT NOT NULL,
     status TEXT NOT NULL DEFAULT 'pending',
     role TEXT NOT NULL DEFAULT 'user',
     email_verified_at TEXT,
     pending_email TEXT,
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL,
     password_changed_at TEXT,
     last_login_at TEXT,
     notice_sent_at TEXT
   );
   CREATE TABLE tokens (
     id INTEGER PRIMARY KEY,
     user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     purpose TEXT NOT NULL,
     token_hash BLOB NOT NULL UNIQUE,
     email TEXT,
     expires_at TEXT NOT NULL,
     used_at TEXT,
     created_at TEXT NOT NULL
   );
   CREATE INDEX tokens_user ON tokens (user_id, purpose);
   CREATE TABLE sessions (
     id INTEGER PRIMARY KEY,
     user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     token_hash BLOB NOT NULL UNIQUE,
     created_at TEXT NOT NULL,
     last_seen_at TEXT NOT NULL,
     expires_at TEXT NOT NULL,
     user_agent TEXT NOT NULL DEFAULT '',
     ip TEXT NOT NULL DEFAULT ''
   );
   CREATE INDEX sessions_user ON sessions (user_id);
   CREATE TABLE activity (
     id INTEGER PRIMARY KEY,
     user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     type TEXT NOT NULL,
     ip TEXT NOT NULL DEFAULT '',
     user_agent TEXT NOT NULL DEFAULT '',
     created_at TEXT NOT NULL
   );
   CREATE INDEX activity_user ON activity (user_id, id);
   CREATE TABLE outbox (
     id INTEGER PRIMARY KEY,
     purpose TEXT NOT NULL,
     to_address TEXT NOT NULL,
     subject TEXT NOT NULL,
     text TEXT,
     html TEXT,
     status TEXT NOT NULL,
     error TEXT,
     message_id TEXT,
     created_at TEXT NOT NULL,
     sent_at TEXT
   );`,
];

/** Resume o User-Agent para a lista de sessões: "Chrome no Windows". */
export function describeAgent(ua = '') {
  const s = String(ua);
  const browser = /Edg\//.test(s) ? 'Edge' : /OPR\/|Opera/.test(s) ? 'Opera' : /Firefox\//.test(s) ? 'Firefox' : /Chrome\//.test(s) ? 'Chrome' : /Safari\//.test(s) ? 'Safari' : /curl\//i.test(s) ? 'curl' : 'Navegador';
  const os = /Windows/.test(s) ? 'Windows' : /Android/.test(s) ? 'Android' : /iPhone|iPad|iOS/.test(s) ? 'iPhone/iPad' : /Mac OS X|Macintosh/.test(s) ? 'macOS' : /Linux/.test(s) ? 'Linux' : '';
  return os ? `${browser} no ${os}` : browser;
}

/** "ana.souza@gmail.com" → "an•••••a@gmail.com" (mostra a quem o link pertence sem expor o endereço inteiro). */
export function maskEmail(email) {
  const [local, domain] = String(email).split('@');
  if (!domain) return '';
  const visible = local.length <= 2 ? local[0] : `${local.slice(0, 2)}${'•'.repeat(Math.max(1, Math.min(6, local.length - 3)))}${local.at(-1)}`;
  return `${visible}@${domain}`;
}

const validationError = (fields) => new HttpError(422, 'validation_failed', 'Confira os campos destacados.', fields);

/**
 * @param {object} o
 * @param {string} o.file caminho do banco ou ":memory:"
 * @param {string} o.baseUrl endereço público da página (para os links dos e-mails)
 * @param {ReturnType<import('./mail.js').createMailer>} [o.mailer] definido depois por setMailer
 * @param {ReturnType<import('./mail.js').templates>} o.mail modelos de e-mail
 * @param {string} [o.adminEmail] quem confirmar este e-mail vira administrador
 * @param {() => Date} [o.now]
 * @param {string} [o.timeZone]
 */
export function createAccounts({ file, baseUrl, mail, adminEmail = '', now = () => new Date(), timeZone = 'America/Sao_Paulo', scrypt }) {
  const db = openDatabase(file, MIGRATIONS);
  const iso = (offsetMs = 0) => new Date(now().getTime() + offsetMs).toISOString();
  const loginLimiter = createRateLimiter({ now: () => now().getTime() });
  const passwordLimiter = createRateLimiter({ now: () => now().getTime() });
  const admin = normalizeEmail(adminEmail);
  const hash = (password) => hashPassword(password, scrypt);
  let mailer = null;
  // Hash de referência para o caso "e-mail não existe": o tempo do scrypt fica igual.
  let dummyHash = null;
  const getDummy = async () => (dummyHash ??= await hash('senha-que-nao-existe-em-lugar-nenhum'));

  const link = (fragment) => `${baseUrl.replace(/\/+$/, '')}/#${fragment}`;
  const send = (purpose, to, message) => mailer?.deliver(purpose, to, message);
  const when = () => new Intl.DateTimeFormat('pt-BR', { timeZone, dateStyle: 'short', timeStyle: 'short' }).format(now());

  const q = {
    userById: db.prepare('SELECT * FROM users WHERE id = ?'),
    userByEmail: db.prepare('SELECT * FROM users WHERE email = ?'),
  };

  function present(u) {
    return {
      id: u.id,
      name: u.name,
      email: u.email,
      status: u.status,
      role: u.role,
      emailVerifiedAt: u.email_verified_at,
      pendingEmail: u.pending_email,
      createdAt: u.created_at,
      passwordChangedAt: u.password_changed_at,
      lastLoginAt: u.last_login_at,
    };
  }

  function record(userId, type, ctx = {}) {
    db.prepare('INSERT INTO activity (user_id, type, ip, user_agent, created_at) VALUES (?, ?, ?, ?, ?)').run(userId, type, String(ctx.ip ?? '').slice(0, 64), describeAgent(ctx.userAgent), iso());
    db.prepare('DELETE FROM activity WHERE user_id = ? AND id NOT IN (SELECT id FROM activity WHERE user_id = ? ORDER BY id DESC LIMIT 50)').run(userId, userId);
  }

  /** Cria um token de uso único; os anteriores do mesmo tipo deixam de valer. */
  function issueToken(userId, purpose, ttlMs, email = null) {
    db.prepare("UPDATE tokens SET used_at = ? WHERE user_id = ? AND purpose = ? AND used_at IS NULL").run(iso(), userId, purpose);
    const { token, hash: tokenHash } = newToken();
    db.prepare('INSERT INTO tokens (user_id, purpose, token_hash, email, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(userId, purpose, tokenHash, email, iso(ttlMs), iso());
    return token;
  }

  /** Último token criado de um tipo (para não reenviar e-mails em sequência). */
  function lastTokenAt(userId, purpose) {
    return db.prepare('SELECT created_at FROM tokens WHERE user_id = ? AND purpose = ? ORDER BY id DESC LIMIT 1').get(userId, purpose)?.created_at ?? null;
  }
  const tooSoon = (at, gapMs) => at && now().getTime() - Date.parse(at) < gapMs;

  /** Valida e consome um token. Erros explicam se é inválido, já usado ou expirado. */
  function consumeToken(token, purpose) {
    if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{40,64}$/.test(token)) throw new HttpError(400, 'invalid_token', 'Link inválido. Confira se copiou o endereço inteiro.');
    const row = db.prepare('SELECT * FROM tokens WHERE token_hash = ? AND purpose = ?').get(hashToken(token), purpose);
    if (!row) throw new HttpError(400, 'invalid_token', 'Link inválido. Confira se copiou o endereço inteiro.');
    if (row.used_at) throw new HttpError(410, 'used_token', 'Este link já foi usado ou foi substituído por um mais novo.');
    if (row.expires_at <= iso()) throw new HttpError(410, 'expired_token', 'Este link expirou. Peça um novo.');
    db.prepare('UPDATE tokens SET used_at = ? WHERE id = ?').run(iso(), row.id);
    return row;
  }

  function createSession(userId, ctx = {}) {
    const { token, hash: tokenHash } = newToken();
    const at = iso();
    db.prepare('INSERT INTO sessions (user_id, token_hash, created_at, last_seen_at, expires_at, user_agent, ip) VALUES (?, ?, ?, ?, ?, ?, ?)').run(
      userId,
      tokenHash,
      at,
      at,
      iso(TTL.sessionMaxMs),
      String(ctx.userAgent ?? '').slice(0, 300),
      String(ctx.ip ?? '').slice(0, 64),
    );
    return token;
  }

  function sendVerification(user) {
    const token = issueToken(user.id, 'verify', TTL.verifyMs);
    send('verify', user.email, mail.verify({ name: user.name, url: link(`verificar=${token}`), hours: TTL.verifyMs / 3_600_000 }));
  }

  async function checkPassword(user, password, key) {
    const wait = passwordLimiter.retryAfter(key);
    if (wait) throw new HttpError(429, 'locked', `Muitas tentativas. Tente de novo em ${Math.ceil(wait / 60)} min.`, { retryAfter: wait });
    if (typeof password !== 'string' || !password || !(await verifyPassword(password, user.password_hash))) {
      const { remaining } = passwordLimiter.fail(key);
      throw new HttpError(403, 'wrong_password', 'Senha atual incorreta.', { password: 'Senha incorreta.', remaining });
    }
    passwordLimiter.reset(key);
  }

  const run = (fn) => transaction(db, fn);

  const accounts = {
    db,
    setMailer(m) {
      mailer = m;
    },

    // -------------------------------------------------------------- cadastro

    async register(input, ctx = {}) {
      const body = input ?? {};
      const errors = validateRegistration({ name: body.name, email: body.email, password: body.password });
      if (body.acceptTerms !== true) errors.acceptTerms = 'É preciso aceitar os termos de uso.';
      if (Object.keys(errors).length) throw validationError(errors);
      const email = normalizeEmail(body.email);
      const name = String(body.name).trim().replace(/\s+/g, ' ');
      const passwordHash = await hash(body.password); // sempre: mesmo tempo com ou sem conta
      const existing = q.userByEmail.get(email);
      run(() => {
        if (!existing) {
          const at = iso();
          const { lastInsertRowid } = db.prepare('INSERT INTO users (name, email, password_hash, created_at, updated_at, password_changed_at) VALUES (?, ?, ?, ?, ?, ?)').run(name, email, passwordHash, at, at, at);
          const user = q.userById.get(Number(lastInsertRowid));
          record(user.id, 'registered', ctx);
          sendVerification(user);
        } else if (existing.status === 'pending') {
          // Quem se cadastra de novo numa conta ainda não confirmada substitui nome e senha.
          // Como o link de confirmação exige a senha, só ativa a conta quem tem o e-mail E a senha.
          db.prepare('UPDATE users SET name = ?, password_hash = ?, updated_at = ?, password_changed_at = ? WHERE id = ?').run(name, passwordHash, iso(), iso(), existing.id);
          if (!tooSoon(lastTokenAt(existing.id, 'verify'), TTL.resendGapMs)) sendVerification(existing);
        } else if (!tooSoon(existing.notice_sent_at, TTL.noticeGapMs)) {
          db.prepare('UPDATE users SET notice_sent_at = ? WHERE id = ?').run(iso(), existing.id);
          send('already_registered', existing.email, mail.alreadyRegistered({ name: existing.name, loginUrl: link('entrar'), resetUrl: link('esqueci') }));
        }
      });
      return { status: 'pending', email };
    },

    resendVerification(input) {
      const emailError = validateEmail(input?.email);
      if (emailError) throw validationError({ email: emailError });
      const user = q.userByEmail.get(normalizeEmail(input.email));
      if (user?.status === 'pending' && !tooSoon(lastTokenAt(user.id, 'verify'), TTL.resendGapMs)) run(() => sendVerification(user));
      return { status: 'sent', waitSeconds: TTL.resendGapMs / 1000 };
    },

    /**
     * Confirma o e-mail. Exige a senha criada no cadastro: isso impede que alguém cadastre
     * o e-mail de outra pessoa com uma senha que ele conhece e espere a vítima clicar no link.
     */
    async verifyEmail(input, ctx = {}) {
      const token = input?.token;
      const row = typeof token === 'string' && /^[A-Za-z0-9_-]{40,64}$/.test(token) ? db.prepare("SELECT * FROM tokens WHERE token_hash = ? AND purpose = 'verify'").get(hashToken(token)) : null;
      if (row && !row.used_at && row.expires_at > iso()) {
        const user = q.userById.get(row.user_id);
        const key = `verify|${user.id}`;
        const wait = passwordLimiter.retryAfter(key);
        if (wait) throw new HttpError(429, 'locked', `Muitas tentativas. Tente de novo em ${Math.ceil(wait / 60)} min.`, { retryAfter: wait });
        if (typeof input?.password !== 'string' || !input.password || !(await verifyPassword(input.password, user.password_hash))) {
          const { remaining } = passwordLimiter.fail(key);
          throw new HttpError(403, 'wrong_password', 'Essa não é a senha criada no cadastro. Se não lembra dela, use "Esqueci minha senha".', { password: 'Senha incorreta.', remaining });
        }
        passwordLimiter.reset(key);
      }
      return run(() => {
        const consumed = consumeToken(token, 'verify'); // explica link inválido, usado ou expirado
        const user = q.userById.get(consumed.user_id);
        if (user.status === 'disabled') throw new HttpError(403, 'account_disabled', 'Esta conta está desativada. Fale com o suporte.');
        const role = admin && user.email === admin ? 'admin' : user.role;
        db.prepare("UPDATE users SET status = 'active', role = ?, email_verified_at = COALESCE(email_verified_at, ?), updated_at = ?, last_login_at = ? WHERE id = ?").run(role, iso(), iso(), iso(), user.id);
        record(user.id, 'email_verified', ctx);
        const session = createSession(user.id, ctx);
        return { user: present(q.userById.get(user.id)), session };
      });
    },

    /** Para a página do link: a quem ele pertence (só o e-mail mascarado) e se ainda vale. */
    describeToken(token, purpose) {
      const row = typeof token === 'string' && /^[A-Za-z0-9_-]{40,64}$/.test(token) ? db.prepare('SELECT t.*, u.email AS user_email FROM tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ? AND t.purpose = ?').get(hashToken(token), purpose) : null;
      if (!row) return { valid: false, reason: 'invalid' };
      if (row.used_at) return { valid: false, reason: 'used' };
      if (row.expires_at <= iso()) return { valid: false, reason: 'expired' };
      return { valid: true, email: maskEmail(purpose === 'email_change' ? row.email : row.user_email), expiresAt: row.expires_at };
    },

    // -------------------------------------------------------------- sessão

    async login(input, ctx = {}) {
      const errors = validateLogin({ email: input?.email, password: input?.password });
      if (Object.keys(errors).length) throw validationError(errors);
      const email = normalizeEmail(input.email);
      const key = `${ctx.ip ?? ''}|${email}`;
      const wait = loginLimiter.retryAfter(key);
      if (wait) throw new HttpError(429, 'locked', `Muitas tentativas erradas. Tente de novo em ${Math.ceil(wait / 60)} min.`, { retryAfter: wait });
      const user = q.userByEmail.get(email);
      const ok = await verifyPassword(input.password, user?.password_hash ?? (await getDummy()));
      if (!user || !ok) {
        const { remaining, locked } = loginLimiter.fail(key);
        if (locked) throw new HttpError(429, 'locked', 'Muitas tentativas erradas. Tente de novo em 15 min.', { retryAfter: loginLimiter.retryAfter(key) });
        throw new HttpError(401, 'invalid_credentials', 'E-mail ou senha incorretos.', { remaining });
      }
      loginLimiter.reset(key);
      if (user.status === 'pending') throw new HttpError(403, 'email_not_verified', 'Confirme seu e-mail antes de entrar. Procure a mensagem na sua caixa de entrada (e no spam).', { email: user.email });
      if (user.status === 'disabled') throw new HttpError(403, 'account_disabled', 'Esta conta está desativada. Fale com o suporte.');
      return run(() => {
        const session = createSession(user.id, ctx);
        db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(iso(), user.id);
        record(user.id, 'login', ctx);
        return { user: present(q.userById.get(user.id)), session };
      });
    },

    /** Sessão válida → { user, session }; renova a validade por inatividade. */
    authenticate(token) {
      if (typeof token !== 'string' || !token) return null;
      const s = db.prepare('SELECT * FROM sessions WHERE token_hash = ?').get(hashToken(token));
      if (!s) return null;
      const at = iso();
      const idleLimit = new Date(Date.parse(s.last_seen_at) + TTL.sessionIdleMs).toISOString();
      if (s.expires_at <= at || idleLimit <= at) {
        db.prepare('DELETE FROM sessions WHERE id = ?').run(s.id);
        return null;
      }
      const user = q.userById.get(s.user_id);
      if (!user || user.status !== 'active') return null;
      if (now().getTime() - Date.parse(s.last_seen_at) > 60_000) db.prepare('UPDATE sessions SET last_seen_at = ? WHERE id = ?').run(at, s.id);
      return { user: present(user), sessionId: s.id };
    },

    logout(token) {
      if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token));
    },

    // -------------------------------------------------------------- senha

    forgotPassword(input) {
      const emailError = validateEmail(input?.email);
      if (emailError) throw validationError({ email: emailError });
      const user = q.userByEmail.get(normalizeEmail(input.email));
      if (user && user.status !== 'disabled' && !tooSoon(lastTokenAt(user.id, 'reset'), TTL.resendGapMs)) {
        run(() => {
          const token = issueToken(user.id, 'reset', TTL.resetMs);
          send('reset', user.email, mail.reset({ name: user.name, url: link(`redefinir=${token}`), minutes: TTL.resetMs / 60_000 }));
        });
      }
      return { status: 'sent' };
    },

    async resetPassword(input, ctx = {}) {
      const row = db.prepare('SELECT t.*, u.email AS user_email FROM tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ? AND t.purpose = ?').get(
        typeof input?.token === 'string' && /^[A-Za-z0-9_-]{40,64}$/.test(input.token) ? hashToken(input.token) : Buffer.alloc(0),
        'reset',
      );
      // Valida a senha antes de gastar o link: um erro de digitação não obriga a pedir outro.
      const passwordError = validatePassword(input?.password, row?.user_email ?? '');
      if (row && passwordError) throw validationError({ password: passwordError });
      const passwordHash = passwordError ? null : await hash(input.password);
      return run(() => {
        const token = consumeToken(input?.token, 'reset');
        if (!passwordHash) throw validationError({ password: passwordError });
        const user = q.userById.get(token.user_id);
        if (user.status === 'disabled') throw new HttpError(403, 'account_disabled', 'Esta conta está desativada. Fale com o suporte.');
        db.prepare("UPDATE users SET password_hash = ?, password_changed_at = ?, updated_at = ?, status = 'active', email_verified_at = COALESCE(email_verified_at, ?) WHERE id = ?").run(passwordHash, iso(), iso(), iso(), user.id);
        db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
        db.prepare("UPDATE tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL AND purpose IN ('reset', 'verify')").run(iso(), user.id);
        record(user.id, 'password_reset', ctx);
        send('password_changed', user.email, mail.passwordChanged({ name: user.name, when: when() }));
        const session = createSession(user.id, ctx);
        return { user: present(q.userById.get(user.id)), session };
      });
    },

    async changePassword(auth, input, ctx = {}) {
      const user = q.userById.get(auth.user.id);
      await checkPassword(user, input?.currentPassword, `pw|${user.id}`);
      const error = validatePassword(input?.newPassword, user.email);
      if (error) throw validationError({ newPassword: error });
      if (input.newPassword === input.currentPassword) throw validationError({ newPassword: 'A nova senha precisa ser diferente da atual.' });
      const passwordHash = await hash(input.newPassword);
      return run(() => {
        db.prepare('UPDATE users SET password_hash = ?, password_changed_at = ?, updated_at = ? WHERE id = ?').run(passwordHash, iso(), iso(), user.id);
        const { changes } = db.prepare('DELETE FROM sessions WHERE user_id = ? AND id <> ?').run(user.id, auth.sessionId);
        db.prepare("UPDATE tokens SET used_at = ? WHERE user_id = ? AND purpose = 'reset' AND used_at IS NULL").run(iso(), user.id);
        record(user.id, 'password_changed', ctx);
        send('password_changed', user.email, mail.passwordChanged({ name: user.name, when: when() }));
        return { otherSessionsClosed: Number(changes) };
      });
    },

    // -------------------------------------------------------------- perfil e e-mail

    updateProfile(auth, input) {
      const unknown = Object.keys(input ?? {}).filter((k) => k !== 'name');
      if (unknown.length) throw validationError({ body: `Campos desconhecidos: ${unknown.join(', ')}.` });
      const error = validateName(input?.name);
      if (error) throw validationError({ name: error });
      const name = String(input.name).trim().replace(/\s+/g, ' ').slice(0, NAME_MAX);
      db.prepare('UPDATE users SET name = ?, updated_at = ? WHERE id = ?').run(name, iso(), auth.user.id);
      return present(q.userById.get(auth.user.id));
    },

    async requestEmailChange(auth, input, ctx = {}) {
      const user = q.userById.get(auth.user.id);
      const emailError = validateEmail(input?.newEmail);
      if (emailError) throw validationError({ newEmail: emailError });
      const email = normalizeEmail(input.newEmail);
      if (email === user.email) throw validationError({ newEmail: 'Esse já é o seu e-mail.' });
      await checkPassword(user, input?.password, `pw|${user.id}`);
      run(() => {
        const taken = q.userByEmail.get(email);
        db.prepare('UPDATE users SET pending_email = ?, updated_at = ? WHERE id = ?').run(email, iso(), user.id);
        if (taken) {
          // Mesma resposta para não revelar contas: o endereço novo recebe um aviso em vez do link.
          db.prepare("UPDATE tokens SET used_at = ? WHERE user_id = ? AND purpose = 'email_change' AND used_at IS NULL").run(iso(), user.id);
          send('email_taken', email, mail.emailTaken({ url: link('entrar') }));
        } else {
          const token = issueToken(user.id, 'email_change', TTL.emailChangeMs, email);
          send('email_change', email, mail.emailChangeConfirm({ name: user.name, url: link(`confirmar-email=${token}`), email, hours: TTL.emailChangeMs / 3_600_000 }));
        }
        send('email_change_notice', user.email, mail.emailChangeNotice({ name: user.name, email }));
        record(user.id, 'email_change_requested', ctx);
      });
      return { pendingEmail: email };
    },

    cancelEmailChange(auth) {
      run(() => {
        db.prepare('UPDATE users SET pending_email = NULL, updated_at = ? WHERE id = ?').run(iso(), auth.user.id);
        db.prepare("UPDATE tokens SET used_at = ? WHERE user_id = ? AND purpose = 'email_change' AND used_at IS NULL").run(iso(), auth.user.id);
      });
      return present(q.userById.get(auth.user.id));
    },

    confirmEmailChange(token, ctx = {}) {
      return run(() => {
        const row = consumeToken(token, 'email_change');
        const user = q.userById.get(row.user_id);
        if (q.userByEmail.get(row.email)) throw new HttpError(409, 'email_taken', 'Esse e-mail passou a ser usado por outra conta. Peça a troca para outro endereço.');
        db.prepare('UPDATE users SET email = ?, pending_email = NULL, email_verified_at = ?, updated_at = ? WHERE id = ?').run(row.email, iso(), iso(), user.id);
        record(user.id, 'email_changed', ctx);
        return { user: present(q.userById.get(user.id)) };
      });
    },

    async deleteAccount(auth, input, ctx = {}) {
      const user = q.userById.get(auth.user.id);
      if (input?.confirm !== 'EXCLUIR') throw validationError({ confirm: 'Digite EXCLUIR para confirmar.' });
      await checkPassword(user, input?.password, `pw|${user.id}`);
      if (user.role === 'admin' && db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND status = 'active'").get().n === 1) {
        throw new HttpError(409, 'last_admin', 'Você é o único administrador. Promova outra pessoa antes de excluir a conta.');
      }
      run(() => {
        send('account_deleted', user.email, mail.accountDeleted({ name: user.name }));
        db.prepare('DELETE FROM users WHERE id = ?').run(user.id);
      });
      void ctx;
    },

    // -------------------------------------------------------------- sessões e atividade

    listSessions(auth) {
      return db
        .prepare('SELECT * FROM sessions WHERE user_id = ? ORDER BY last_seen_at DESC')
        .all(auth.user.id)
        .map((s) => ({ id: s.id, device: describeAgent(s.user_agent), ip: s.ip, createdAt: s.created_at, lastSeenAt: s.last_seen_at, current: s.id === auth.sessionId }));
    },

    revokeSession(auth, id, ctx = {}) {
      if (id === auth.sessionId) throw new HttpError(400, 'current_session', 'Para encerrar esta sessão, use Sair.');
      const { changes } = db.prepare('DELETE FROM sessions WHERE id = ? AND user_id = ?').run(id, auth.user.id);
      if (!changes) throw new HttpError(404, 'not_found', 'Sessão não encontrada.');
      record(auth.user.id, 'session_revoked', ctx);
    },

    revokeOtherSessions(auth, ctx = {}) {
      const { changes } = db.prepare('DELETE FROM sessions WHERE user_id = ? AND id <> ?').run(auth.user.id, auth.sessionId);
      if (changes) record(auth.user.id, 'sessions_revoked', ctx);
      return { closed: Number(changes) };
    },

    activity(auth) {
      return db
        .prepare('SELECT type, ip, user_agent, created_at FROM activity WHERE user_id = ? ORDER BY id DESC LIMIT 20')
        .all(auth.user.id)
        .map((a) => ({ type: a.type, ip: a.ip, device: a.user_agent, at: a.created_at }));
    },

    // -------------------------------------------------------------- administração

    listUsers({ q: text = '', status, page = 1, pageSize = 20 } = {}) {
      const where = [];
      const args = [];
      if (text) {
        where.push("(lower(name) LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\')");
        const like = `%${text.toLowerCase().replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
        args.push(like, like);
      }
      if (status) {
        where.push('status = ?');
        args.push(status);
      }
      const sql = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const total = db.prepare(`SELECT COUNT(*) AS n FROM users ${sql}`).get(...args).n;
      const items = db
        .prepare(`SELECT * FROM users ${sql} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`)
        .all(...args, pageSize, (page - 1) * pageSize)
        .map((u) => ({ ...present(u), sessions: db.prepare('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?').get(u.id).n }));
      const counts = Object.fromEntries(STATUSES.map((s) => [s, 0]));
      for (const r of db.prepare('SELECT status, COUNT(*) AS n FROM users GROUP BY status').all()) counts[r.status] = r.n;
      return { items, total, page, pageSize, pages: Math.max(1, Math.ceil(total / pageSize)), counts };
    },

    adminUpdateUser(auth, id, input, ctx = {}) {
      const target = q.userById.get(id);
      if (!target) throw new HttpError(404, 'not_found', 'Usuário não encontrado.');
      const unknown = Object.keys(input ?? {}).filter((k) => !['status', 'role'].includes(k));
      const errors = {};
      if (unknown.length) errors.body = `Campos desconhecidos: ${unknown.join(', ')}.`;
      if (input?.status !== undefined && !['active', 'disabled'].includes(input.status)) errors.status = 'Use active ou disabled.';
      if (input?.role !== undefined && !ROLES.includes(input.role)) errors.role = 'Use user ou admin.';
      if (Object.keys(errors).length) throw validationError(errors);
      if (id === auth.user.id) throw new HttpError(409, 'self_update', 'Você não pode mudar a própria situação ou papel.');
      if (input.status === 'active' && target.status === 'pending') throw new HttpError(409, 'not_verified', 'Esta pessoa ainda não confirmou o e-mail. Reenvie a confirmação.');
      return run(() => {
        const status = input.status ?? target.status;
        db.prepare('UPDATE users SET status = ?, role = ?, updated_at = ? WHERE id = ?').run(status, input.role ?? target.role, iso(), id);
        if (status === 'disabled') db.prepare('DELETE FROM sessions WHERE user_id = ?').run(id);
        if (input.status && input.status !== target.status) record(id, input.status === 'disabled' ? 'disabled_by_admin' : 'enabled_by_admin', ctx);
        return present(q.userById.get(id));
      });
    },

    adminResendVerification(id) {
      const user = q.userById.get(id);
      if (!user) throw new HttpError(404, 'not_found', 'Usuário não encontrado.');
      if (user.status !== 'pending') throw new HttpError(409, 'already_verified', 'Esta conta já confirmou o e-mail.');
      if (tooSoon(lastTokenAt(id, 'verify'), TTL.resendGapMs)) throw new HttpError(429, 'too_soon', 'Um e-mail foi enviado há menos de 1 minuto.', { retryAfter: 60 });
      run(() => sendVerification(user));
      return { status: 'sent' };
    },

    // -------------------------------------------------------------- caixa de saída

    outbox: {
      add({ purpose, to, subject, text, html, status }) {
        return Number(db.prepare('INSERT INTO outbox (purpose, to_address, subject, text, html, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)').run(purpose, to, subject, text, html, status, iso()).lastInsertRowid);
      },
      mark(id, { status, error = null, messageId = null }) {
        db.prepare('UPDATE outbox SET status = ?, error = ?, message_id = ?, sent_at = ? WHERE id = ?').run(status, error, messageId, status === 'sent' ? iso() : null, id);
      },
      list(limit = 50) {
        return db
          .prepare('SELECT * FROM outbox ORDER BY id DESC LIMIT ?')
          .all(limit)
          .map((m) => ({ id: m.id, purpose: m.purpose, to: m.to_address, subject: m.subject, text: m.text, html: m.html, status: m.status, error: m.error, createdAt: m.created_at, sentAt: m.sent_at }));
      },
      clear() {
        db.prepare('DELETE FROM outbox').run();
      },
    },

    /** Remove sessões e tokens vencidos (o servidor chama de hora em hora). */
    cleanup() {
      const at = iso();
      const sessions = db.prepare('DELETE FROM sessions WHERE expires_at <= ? OR last_seen_at <= ?').run(at, iso(-TTL.sessionIdleMs)).changes;
      const tokens = db.prepare('DELETE FROM tokens WHERE expires_at <= ? OR used_at <= ?').run(iso(-TTL.verifyMs), iso(-TTL.verifyMs)).changes;
      return { sessions: Number(sessions), tokens: Number(tokens) };
    },

    counts() {
      return db.prepare("SELECT COUNT(*) AS total, COALESCE(SUM(status = 'active'), 0) AS active FROM users").get();
    },

    close() {
      db.close();
    },
  };
  return accounts;
}

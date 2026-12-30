import '@fontsource/archivo/400.css';
import '@fontsource/archivo/600.css';
import '@fontsource/archivo/800.css';
import '@fontsource/azeret-mono/500.css';
import './style.css';

import { NAME_MAX, PASSWORD_MAX, PASSWORD_MIN, passwordChecks, passwordStrength, suggestEmail, validateEmail, validateName, validatePassword } from '../server/shared/validation.js';
import { ApiError, api, parseHash } from './lib/api.js';
import { ACTIVITY, ROLE, STATUS, clock, formatDate, initials, plural, relative } from './lib/format.js';

const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
const PENDING_KEY = 'cracha:pendente';
const INTERNAL = /^#(verificar|redefinir|confirmar-email)=[\w-]+$|^#(entrar|esqueci|criar|conta)$/;

const state = { user: null, devOutbox: false, tokens: {}, adminQuery: { q: '', status: '', page: 1 } };

/** Cria elementos sem innerHTML: os dados vêm de pessoas. */
function h(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs ?? {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'dataset') Object.assign(node.dataset, v);
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else if (v === true) node.setAttribute(k, '');
    else node.setAttribute(k, v);
  }
  node.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}

let toastTimer;
function toast(message) {
  const t = $('#toast');
  t.textContent = message;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), 3800);
}

let routeSeq = 0; // cada navegação ganha um número; respostas de telas antigas são descartadas
const stale = (seq) => seq !== routeSeq;

const timers = new Set();
/** Contagem regressiva que some ao trocar de tela. */
function countdown(seconds, onTick, onDone) {
  let left = seconds;
  onTick(left);
  const id = setInterval(() => {
    left -= 1;
    if (left <= 0) {
      clearInterval(id);
      timers.delete(id);
      onDone();
    } else onTick(left);
  }, 1000);
  timers.add(id);
}

function getPending() {
  try {
    return sessionStorage.getItem(PENDING_KEY) ?? '';
  } catch {
    return '';
  }
}
function setPending(email) {
  try {
    if (email) sessionStorage.setItem(PENDING_KEY, email);
    else sessionStorage.removeItem(PENDING_KEY);
  } catch {
    // sem sessionStorage: a tela "confira seu e-mail" só não sobrevive a recarregar
  }
}

// ------------------------------------------------------------------ peças de formulário

function field({ name, label, type = 'text', autocomplete, value = '', hint, maxlength, inputmode }) {
  return h(
    'div',
    { class: 'field' },
    h('label', { for: `f-${name}` }, label),
    h('input', { id: `f-${name}`, name, type, autocomplete, value, maxlength, inputmode, spellcheck: type === 'email' ? 'false' : null, 'aria-describedby': `e-${name}${hint ? ` h-${name}` : ''}` }),
    hint ? h('small', { class: 'hint', id: `h-${name}` }, hint) : '',
    h('small', { class: 'error', id: `e-${name}`, dataset: { error: name } }),
  );
}

/** Senha com mostrar/ocultar, aviso de Caps Lock e (opcional) lista de regras e medidor de força. */
function passwordField({ name, label, autocomplete = 'current-password', rules = false, emailFrom = null }) {
  const input = h('input', { id: `f-${name}`, name, type: 'password', autocomplete, maxlength: String(PASSWORD_MAX), 'aria-describedby': `e-${name}${rules ? ` r-${name}` : ''}` });
  const toggle = h('button', { type: 'button', class: 'reveal', 'aria-label': 'Mostrar senha', 'aria-pressed': 'false' }, 'mostrar');
  const caps = h('small', { class: 'caps', hidden: true }, 'Caps Lock ligado');
  const checks = rules
    ? h(
        'ul',
        { class: 'rules', id: `r-${name}` },
        h('li', { dataset: { rule: 'length' } }, `Pelo menos ${PASSWORD_MIN} caracteres`),
        h('li', { dataset: { rule: 'common' } }, 'Não é uma senha comum'),
        emailFrom ? h('li', { dataset: { rule: 'email' } }, 'Não contém seu e-mail') : '',
      )
    : '';
  const meter = rules ? h('div', { class: 'meter', 'aria-hidden': 'true' }, h('span', { class: 'meter__bar' }), h('span', { class: 'meter__label' })) : '';
  const update = () => {
    if (!rules) return;
    const email = emailFrom ? (emailFrom() ?? '') : '';
    const result = passwordChecks(input.value, email);
    for (const li of $$('li', checks)) li.classList.toggle('is-ok', Boolean(result[li.dataset.rule]));
    const { score, label: text } = passwordStrength(input.value);
    meter.dataset.score = String(score);
    $('.meter__label', meter).textContent = text;
  };
  input.addEventListener('input', update);
  input.addEventListener('keyup', (e) => (caps.hidden = !e.getModifierState?.('CapsLock')));
  toggle.addEventListener('click', () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    toggle.textContent = show ? 'ocultar' : 'mostrar';
    toggle.setAttribute('aria-pressed', String(show));
    toggle.setAttribute('aria-label', show ? 'Ocultar senha' : 'Mostrar senha');
  });
  const wrap = h('div', { class: 'field' }, h('label', { for: `f-${name}` }, label), h('div', { class: 'password' }, input, toggle), caps, checks, meter, h('small', { class: 'error', id: `e-${name}`, dataset: { error: name } }));
  wrap.refresh = update;
  return wrap;
}

function emailField({ name = 'email', label = 'E-mail', value = '' } = {}) {
  const wrap = field({ name, label, type: 'email', autocomplete: 'email', value, inputmode: 'email', maxlength: '254' });
  const input = $('input', wrap);
  const tip = h('small', { class: 'suggest', hidden: true });
  wrap.insertBefore(tip, $('.error', wrap));
  input.addEventListener('blur', () => {
    const fix = suggestEmail(input.value);
    tip.hidden = !fix;
    if (fix) {
      tip.replaceChildren(
        'Você quis dizer ',
        h(
          'button',
          {
            type: 'button',
            class: 'link',
            onclick: () => {
              input.value = fix;
              tip.hidden = true;
              input.dispatchEvent(new Event('input'));
            },
          },
          fix,
        ),
        '?',
      );
    }
  });
  return wrap;
}

function formMessage() {
  return h('p', { class: 'form-msg', role: 'alert' });
}

/** Mostra erros por campo (do navegador ou da API) e foca o primeiro. */
function showErrors(form, errors) {
  for (const el of $$('[data-error]', form)) el.textContent = '';
  for (const input of $$('input', form)) input.removeAttribute('aria-invalid');
  let first = null;
  for (const [key, message] of Object.entries(errors ?? {})) {
    const target = $(`[data-error="${key}"]`, form);
    if (!target) continue;
    target.textContent = message;
    const input = $(`[name="${key}"]`, form);
    if (input) {
      input.setAttribute('aria-invalid', 'true');
      first ??= input;
    }
  }
  first?.focus();
  return Boolean(first);
}

function setMessage(form, text, tone = 'error') {
  const msg = $('.form-msg', form);
  msg.textContent = text;
  msg.dataset.tone = tone;
}

/** Envia um formulário: trava o botão, trata erros por campo e mensagens gerais. */
async function submit(form, run) {
  const button = $('button[type="submit"]', form);
  setMessage(form, '');
  button.disabled = true;
  try {
    await run();
  } catch (error) {
    if (!(error instanceof ApiError)) {
      console.error(error);
      setMessage(form, 'Algo deu errado. Tente de novo.');
    } else if (error.status === 422 && showErrors(form, error.details)) {
      setMessage(form, 'Confira os campos destacados.');
    } else {
      setMessage(form, error.message);
      if (error.details && typeof error.details === 'object') showErrors(form, Object.fromEntries(Object.entries(error.details).filter(([, v]) => typeof v === 'string')));
    }
    throw error;
  } finally {
    button.disabled = false;
  }
}
const quiet = (promise) => promise.catch(() => {});

// ------------------------------------------------------------------ crachá (moldura das telas de acesso)

function badge({ strip = 'Visitante', tone = 'visitor', title, lead }, ...content) {
  return h(
    'section',
    { class: 'badge', dataset: { tone } },
    h('span', { class: 'badge__clip', 'aria-hidden': 'true' }),
    h('p', { class: 'badge__strip' }, strip),
    h('div', { class: 'badge__body' }, h('h1', { class: 'badge__title' }, title), lead ? h('p', { class: 'badge__lead' }, lead) : '', ...content),
  );
}

function show(...nodes) {
  for (const id of timers) clearInterval(id);
  timers.clear();
  $('#stage').replaceChildren(...nodes);
  $('#stage').focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

function updateNav() {
  $('#nav').hidden = !state.user;
  $('#nav-admin').hidden = state.user?.role !== 'admin';
  $('#brand').setAttribute('href', state.user ? '#conta' : '#entrar');
  const { view } = parseHash(location.hash);
  for (const a of $$('[data-nav]')) a.setAttribute('aria-current', a.dataset.nav === view ? 'page' : 'false');
}

function signedIn(user, message) {
  state.user = user;
  updateNav();
  if (message) toast(message);
  location.hash = '#conta';
}

// ------------------------------------------------------------------ entrar

function viewLogin(notice) {
  const form = h(
    'form',
    { class: 'form', novalidate: true },
    emailField({ value: getPending() }),
    passwordField({ name: 'password', label: 'Senha' }),
    h('p', { class: 'form-aside' }, h('a', { href: '#esqueci' }, 'Esqueci minha senha')),
    formMessage(),
    h('div', { class: 'resend-box', hidden: true }),
    h('button', { type: 'submit', class: 'btn btn--primary' }, 'Entrar'),
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const email = form.elements.namedItem('email').value;
    const errors = {};
    if (validateEmail(email)) errors.email = validateEmail(email);
    if (!form.elements.namedItem('password').value) errors.password = 'Informe sua senha';
    if (showErrors(form, errors)) return;
    $('.resend-box', form).hidden = true;
    quiet(
      submit(form, async () => {
        const { user } = await api('/api/login', { method: 'POST', body: { email, password: form.elements.namedItem('password').value } });
        setPending('');
        signedIn(user, `Olá, ${user.name.split(' ')[0]}!`);
      }).catch((error) => {
        if (error.code === 'invalid_credentials' && error.details?.remaining !== undefined) {
          setMessage(form, `E-mail ou senha incorretos. ${error.details.remaining ? `${plural(error.details.remaining, 'tentativa restante', 'tentativas restantes')} antes do bloqueio.` : ''}`);
        }
        if (error.code === 'locked') {
          const button = $('button[type="submit"]', form);
          button.disabled = true;
          countdown(error.retryAfter || 900, (s) => setMessage(form, `Muitas tentativas erradas. Tente de novo em ${clock(s)}.`), () => {
            button.disabled = false;
            setMessage(form, '');
          });
          setTimeout(() => (button.disabled = true));
        }
        if (error.code === 'email_not_verified') {
          const box = $('.resend-box', form);
          box.hidden = false;
          box.replaceChildren(resendButton(error.details?.email ?? email));
        }
      }),
    );
  });
  show(
    badge(
      { title: 'Entrar', lead: notice ?? 'Use o e-mail e a senha da sua conta.' },
      form,
      h('p', { class: 'switch' }, 'Ainda não tem conta? ', h('a', { href: '#criar' }, 'Criar conta')),
    ),
  );
}

/** Botão "Reenviar link" com espera de 60 s entre envios. */
function resendButton(email) {
  const button = h('button', { type: 'button', class: 'btn btn--ghost' }, 'Reenviar link de confirmação');
  const note = h('small', { class: 'hint', role: 'status' });
  const wait = (seconds) => {
    button.disabled = true;
    countdown(seconds, (s) => (button.textContent = `Reenviar em ${clock(s)}`), () => {
      button.disabled = false;
      button.textContent = 'Reenviar link de confirmação';
    });
  };
  button.addEventListener('click', async () => {
    try {
      const r = await api('/api/verify/resend', { method: 'POST', body: { email } });
      note.textContent = 'Se a conta estiver aguardando confirmação, um novo link foi enviado.';
      wait(r.waitSeconds);
      refreshOutbox();
    } catch (error) {
      note.textContent = error.message;
      if (error.retryAfter) wait(error.retryAfter);
    }
  });
  return h('div', { class: 'resend' }, button, note);
}

// ------------------------------------------------------------------ criar conta

function viewRegister() {
  const email = emailField();
  const password = passwordField({ name: 'password', label: 'Senha', autocomplete: 'new-password', rules: true, emailFrom: () => $('input', email).value });
  $('input', email).addEventListener('input', () => password.refresh());
  const form = h(
    'form',
    { class: 'form', novalidate: true },
    field({ name: 'name', label: 'Nome', autocomplete: 'name', maxlength: String(NAME_MAX) }),
    email,
    password,
    h(
      'div',
      { class: 'field field--check' },
      h('label', { class: 'check' }, h('input', { type: 'checkbox', name: 'acceptTerms', id: 'f-acceptTerms' }), ' Li e aceito os termos de uso e a política de privacidade'),
      h('small', { class: 'error', dataset: { error: 'acceptTerms' } }),
    ),
    formMessage(),
    h('button', { type: 'submit', class: 'btn btn--primary' }, 'Criar conta'),
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const body = { name: form.elements.namedItem('name').value, email: form.elements.namedItem('email').value, password: form.elements.namedItem('password').value, acceptTerms: form.elements.namedItem('acceptTerms').checked };
    const errors = {};
    if (validateName(body.name)) errors.name = validateName(body.name);
    if (validateEmail(body.email)) errors.email = validateEmail(body.email);
    if (validatePassword(body.password, body.email)) errors.password = validatePassword(body.password, body.email);
    if (!body.acceptTerms) errors.acceptTerms = 'É preciso aceitar os termos de uso.';
    if (showErrors(form, errors)) return;
    quiet(
      submit(form, async () => {
        const r = await api('/api/register', { method: 'POST', body });
        setPending(r.email);
        refreshOutbox();
        location.hash = '#confirme';
      }),
    );
  });
  show(
    badge(
      { title: 'Criar conta', lead: 'Depois do cadastro, enviamos um link para confirmar seu e-mail.' },
      form,
      h('p', { class: 'switch' }, 'Já tem conta? ', h('a', { href: '#entrar' }, 'Entrar')),
    ),
  );
}

function viewCheckEmail() {
  const email = getPending();
  if (!email) {
    location.hash = '#entrar';
    return;
  }
  show(
    badge(
      { title: 'Confira seu e-mail', lead: null },
      h('p', { class: 'mail-sent' }, 'Enviamos um link de confirmação para ', h('strong', { class: 'mono' }, email), '. Ele vale por 24 horas.'),
      h('ul', { class: 'tips' }, h('li', {}, 'Abra a mensagem “Confirme seu e-mail” e clique no botão.'), h('li', {}, 'Não chegou? Olhe a pasta de spam ou promoções.'), h('li', {}, 'O link pede a senha que você acabou de criar.')),
      resendButton(email),
      h(
        'p',
        { class: 'switch' },
        'E-mail errado? ',
        h(
          'a',
          {
            href: '#criar',
            onclick: () => setPending(''),
          },
          'Cadastrar de novo',
        ),
      ),
    ),
  );
}

// ------------------------------------------------------------------ esqueci / redefinir

function viewForgot() {
  const form = h('form', { class: 'form', novalidate: true }, emailField({ value: getPending() }), formMessage(), h('button', { type: 'submit', class: 'btn btn--primary' }, 'Enviar link'));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const error = validateEmail(form.elements.namedItem('email').value);
    if (showErrors(form, error ? { email: error } : {})) return;
    quiet(
      submit(form, async () => {
        await api('/api/password/forgot', { method: 'POST', body: { email: form.elements.namedItem('email').value } });
        refreshOutbox();
        form.replaceChildren(h('p', { class: 'mail-sent' }, 'Se existir uma conta com ', h('strong', { class: 'mono' }, form.elements.namedItem('email').value.trim().toLowerCase()), ', enviamos um link para criar uma nova senha. Ele vale por 30 minutos.'), h('a', { class: 'btn btn--ghost', href: '#entrar' }, 'Voltar para entrar'));
      }),
    );
  });
  show(badge({ title: 'Esqueci minha senha', lead: 'Informe o e-mail da conta. Se ela existir, você recebe um link para criar outra senha.' }, form, h('p', { class: 'switch' }, h('a', { href: '#entrar' }, 'Voltar para entrar'))));
}

const LINK_PROBLEM = {
  invalid: 'Este link não é válido. Confira se abriu o endereço inteiro, sem cortes.',
  used: 'Este link já foi usado ou foi substituído por um mais novo.',
  expired: 'Este link expirou.',
};

/** Confere o link antes de mostrar o formulário. */
async function inspect(token, purpose) {
  if (!token) return { valid: false, reason: 'invalid' };
  return api('/api/links/inspect', { method: 'POST', body: { token, purpose } });
}

function brokenLink(title, reason, action) {
  show(badge({ title, lead: LINK_PROBLEM[reason] ?? LINK_PROBLEM.invalid, strip: 'Link', tone: 'warn' }, action));
}

async function viewVerify(token) {
  const seq = routeSeq;
  const info = await inspect(token, 'verify');
  if (stale(seq)) return undefined;
  if (!info.valid) {
    const email = getPending();
    return brokenLink('Confirmar e-mail', info.reason, email ? resendButton(email) : h('a', { class: 'btn btn--ghost', href: '#entrar' }, 'Entrar para pedir outro link'));
  }
  const form = h('form', { class: 'form', novalidate: true }, passwordField({ name: 'password', label: 'Senha criada no cadastro' }), formMessage(), h('button', { type: 'submit', class: 'btn btn--primary' }, 'Confirmar e entrar'));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    if (showErrors(form, form.elements.namedItem('password').value ? {} : { password: 'Digite a senha que você criou' })) return;
    quiet(
      submit(form, async () => {
        const { user } = await api('/api/verify', { method: 'POST', body: { token, password: form.elements.namedItem('password').value } });
        delete state.tokens.verificar;
        setPending('');
        signedIn(user, 'E-mail confirmado. Bem-vindo(a) ao Crachá!');
      }).catch((error) => {
        if (error.code === 'wrong_password') setMessage(form, `${error.message}${error.details?.remaining !== undefined ? ` (${plural(error.details.remaining, 'tentativa', 'tentativas')})` : ''}`);
      }),
    );
  });
  show(
    badge(
      { title: 'Confirmar e-mail', lead: null },
      h('p', { class: 'mail-sent' }, 'Confirmando a conta de ', h('strong', { class: 'mono' }, info.email), '. Por segurança, digite a senha que você criou no cadastro.'),
      form,
      h('p', { class: 'switch' }, 'Não lembra a senha? ', h('a', { href: '#esqueci' }, 'Criar outra pelo e-mail')),
    ),
  );
}

async function viewReset(token) {
  const seq = routeSeq;
  const info = await inspect(token, 'reset');
  if (stale(seq)) return undefined;
  if (!info.valid) return brokenLink('Criar nova senha', info.reason, h('a', { class: 'btn btn--ghost', href: '#esqueci' }, 'Pedir outro link'));
  const form = h('form', { class: 'form', novalidate: true }, passwordField({ name: 'password', label: 'Nova senha', autocomplete: 'new-password', rules: true }), formMessage(), h('button', { type: 'submit', class: 'btn btn--primary' }, 'Salvar nova senha'));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const error = validatePassword(form.elements.namedItem('password').value);
    if (showErrors(form, error ? { password: error } : {})) return;
    quiet(
      submit(form, async () => {
        const { user } = await api('/api/password/reset', { method: 'POST', body: { token, password: form.elements.namedItem('password').value } });
        delete state.tokens.redefinir;
        signedIn(user, 'Senha nova salva. Os outros aparelhos saíram da conta.');
      }),
    );
  });
  show(badge({ title: 'Criar nova senha', lead: null }, h('p', { class: 'mail-sent' }, 'Conta ', h('strong', { class: 'mono' }, info.email), '. Ao salvar, todos os aparelhos conectados saem da conta.'), form));
}

async function viewConfirmEmail(token) {
  const seq = routeSeq;
  const info = await inspect(token, 'email_change');
  if (stale(seq)) return undefined;
  if (!info.valid) return brokenLink('Confirmar novo e-mail', info.reason, h('a', { class: 'btn btn--ghost', href: state.user ? '#conta' : '#entrar' }, state.user ? 'Ir para minha conta' : 'Entrar'));
  const form = h('form', { class: 'form' }, formMessage(), h('button', { type: 'submit', class: 'btn btn--primary' }, 'Confirmar novo e-mail'));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    quiet(
      submit(form, async () => {
        const { user } = await api('/api/email/confirm', { method: 'POST', body: { token } });
        delete state.tokens['confirmar-email'];
        if (state.user) state.user = user;
        toast(`Pronto: seu e-mail agora é ${user.email}.`);
        location.hash = state.user ? '#conta' : '#entrar';
      }),
    );
  });
  show(badge({ title: 'Confirmar novo e-mail', lead: null }, h('p', { class: 'mail-sent' }, 'A conta passará a usar ', h('strong', { class: 'mono' }, info.email), '.'), form));
}

// ------------------------------------------------------------------ minha conta

function card(title, lead, ...content) {
  return h('section', { class: 'panel' }, h('h2', {}, title), lead ? h('p', { class: 'panel__lead' }, lead) : '', ...content);
}

async function viewAccount() {
  const u = state.user;
  const seq = routeSeq;
  const [sessions, activity] = await Promise.all([api('/api/me/sessions'), api('/api/me/activity')]);
  if (stale(seq)) return;

  const nameForm = h('form', { class: 'form form--inline', novalidate: true }, field({ name: 'name', label: 'Nome', autocomplete: 'name', value: u.name, maxlength: String(NAME_MAX) }), formMessage(), h('button', { type: 'submit', class: 'btn' }, 'Salvar nome'));
  nameForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const error = validateName(nameForm.elements.namedItem('name').value);
    if (showErrors(nameForm, error ? { name: error } : {})) return;
    quiet(
      submit(nameForm, async () => {
        state.user = (await api('/api/me', { method: 'PATCH', body: { name: nameForm.elements.namedItem('name').value } })).user;
        toast('Nome atualizado.');
        viewAccount();
      }),
    );
  });

  const emailForm = h(
    'form',
    { class: 'form', novalidate: true },
    emailField({ name: 'newEmail', label: 'Novo e-mail' }),
    passwordField({ name: 'password', label: 'Senha atual' }),
    formMessage(),
    h('button', { type: 'submit', class: 'btn' }, 'Enviar confirmação'),
  );
  emailForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const errors = {};
    if (validateEmail(emailForm.elements.namedItem('newEmail').value)) errors.newEmail = validateEmail(emailForm.elements.namedItem('newEmail').value);
    if (!emailForm.elements.namedItem('password').value) errors.password = 'Informe sua senha';
    if (showErrors(emailForm, errors)) return;
    quiet(
      submit(emailForm, async () => {
        const r = await api('/api/me/email', { method: 'POST', body: { newEmail: emailForm.elements.namedItem('newEmail').value, password: emailForm.elements.namedItem('password').value } });
        state.user = { ...state.user, pendingEmail: r.pendingEmail };
        refreshOutbox();
        toast(`Enviamos a confirmação para ${r.pendingEmail}.`);
        viewAccount();
      }),
    );
  });

  const pwForm = h(
    'form',
    { class: 'form', novalidate: true },
    passwordField({ name: 'currentPassword', label: 'Senha atual' }),
    passwordField({ name: 'newPassword', label: 'Nova senha', autocomplete: 'new-password', rules: true, emailFrom: () => u.email }),
    formMessage(),
    h('button', { type: 'submit', class: 'btn' }, 'Trocar senha'),
  );
  pwForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const errors = {};
    if (!pwForm.elements.namedItem('currentPassword').value) errors.currentPassword = 'Informe sua senha atual';
    const weak = validatePassword(pwForm.elements.namedItem('newPassword').value, u.email);
    if (weak) errors.newPassword = weak;
    if (showErrors(pwForm, errors)) return;
    quiet(
      submit(pwForm, async () => {
        const r = await api('/api/me/password', { method: 'POST', body: { currentPassword: pwForm.elements.namedItem('currentPassword').value, newPassword: pwForm.elements.namedItem('newPassword').value } });
        toast(r.otherSessionsClosed ? `Senha trocada. ${plural(r.otherSessionsClosed, 'outro aparelho saiu', 'outros aparelhos saíram')} da conta.` : 'Senha trocada.');
        refreshOutbox();
        viewAccount();
      }).catch((error) => {
        if (error.code === 'wrong_password') showErrors(pwForm, { currentPassword: 'Senha incorreta.' });
      }),
    );
  });

  const deleteForm = h(
    'form',
    { class: 'form', novalidate: true },
    passwordField({ name: 'password', label: 'Sua senha' }),
    field({ name: 'confirm', label: 'Digite EXCLUIR para confirmar', autocomplete: 'off' }),
    formMessage(),
    h('button', { type: 'submit', class: 'btn btn--danger' }, 'Excluir minha conta'),
  );
  deleteForm.addEventListener('submit', (e) => {
    e.preventDefault();
    quiet(
      submit(deleteForm, async () => {
        await api('/api/me/delete', { method: 'POST', body: { password: deleteForm.elements.namedItem('password').value, confirm: deleteForm.elements.namedItem('confirm').value.trim() } });
        state.user = null;
        updateNav();
        refreshOutbox();
        toast('Conta excluída. Sentiremos sua falta.');
        location.hash = '#entrar';
      }).catch((error) => {
        if (error.code === 'wrong_password') showErrors(deleteForm, { password: 'Senha incorreta.' });
      }),
    );
  });

  const others = sessions.items.filter((s) => !s.current).length;
  show(
    h(
      'div',
      { class: 'account' },
      h(
        'aside',
        { class: 'account__badge' },
        h(
          'section',
          { class: 'badge badge--member', dataset: { tone: u.role === 'admin' ? 'admin' : 'member' } },
          h('span', { class: 'badge__clip', 'aria-hidden': 'true' }),
          h('p', { class: 'badge__strip' }, ROLE[u.role]),
          h(
            'div',
            { class: 'badge__body' },
            h('span', { class: 'avatar', 'aria-hidden': 'true' }, initials(u.name)),
            h('h1', { class: 'badge__name' }, u.name),
            h('p', { class: 'mono badge__email' }, u.email),
            h(
              'dl',
              { class: 'badge__facts' },
              h('div', {}, h('dt', {}, 'Membro desde'), h('dd', {}, formatDate(u.createdAt))),
              h('div', {}, h('dt', {}, 'E-mail confirmado'), h('dd', {}, formatDate(u.emailVerifiedAt))),
              h('div', {}, h('dt', {}, 'Senha alterada'), h('dd', {}, relative(u.passwordChangedAt))),
            ),
            h('p', { class: 'badge__code mono', 'aria-hidden': 'true' }, `Nº ${String(u.id).padStart(6, '0')}`),
          ),
        ),
      ),
      h(
        'div',
        { class: 'account__panels' },
        card('Perfil', null, nameForm),
        card(
          'E-mail',
          'A troca só vale depois da confirmação no endereço novo. O endereço atual recebe um aviso.',
          u.pendingEmail
            ? h(
                'p',
                { class: 'pending' },
                'Aguardando confirmação em ',
                h('strong', { class: 'mono' }, u.pendingEmail),
                '. ',
                h(
                  'button',
                  {
                    type: 'button',
                    class: 'link',
                    id: 'cancel-email',
                    onclick: async () => {
                      state.user = (await api('/api/me/email', { method: 'DELETE' })).user;
                      toast('Troca de e-mail cancelada.');
                      viewAccount();
                    },
                  },
                  'Cancelar troca',
                ),
              )
            : '',
          emailForm,
        ),
        card('Senha', 'Trocar a senha desconecta os outros aparelhos.', pwForm),
        card(
          'Aparelhos conectados',
          null,
          h(
            'ul',
            { class: 'sessions' },
            sessions.items.map((s) =>
              h(
                'li',
                { class: s.current ? 'is-current' : '' },
                h('div', {}, h('strong', {}, s.device), s.current ? h('span', { class: 'chip' }, 'este aparelho') : '', h('small', {}, `${s.ip || 'IP desconhecido'} · entrou em ${formatDate(s.createdAt, { time: true })} · ${s.current ? 'agora' : `ativo ${relative(s.lastSeenAt)}`}`)),
                s.current
                  ? ''
                  : h(
                      'button',
                      {
                        type: 'button',
                        class: 'btn btn--small',
                        dataset: { revoke: s.id },
                        onclick: async () => {
                          await api(`/api/me/sessions/${s.id}`, { method: 'DELETE' });
                          toast(`${s.device} foi desconectado.`);
                          viewAccount();
                        },
                      },
                      'Desconectar',
                    ),
              ),
            ),
          ),
          others
            ? h(
                'button',
                {
                  type: 'button',
                  class: 'btn btn--ghost',
                  id: 'revoke-others',
                  onclick: async () => {
                    const r = await api('/api/me/sessions/revoke-others', { method: 'POST' });
                    toast(`${plural(r.closed, 'aparelho desconectado', 'aparelhos desconectados')}.`);
                    viewAccount();
                  },
                },
                `Sair de todos os outros (${others})`,
              )
            : '',
        ),
        card(
          'Atividade recente',
          null,
          h(
            'ol',
            { class: 'activity' },
            activity.items.map((a) => h('li', {}, h('span', {}, ACTIVITY[a.type] ?? a.type), h('small', {}, `${formatDate(a.at, { time: true })}${a.device ? ` · ${a.device}` : ''}`))),
          ),
        ),
        h('details', { class: 'panel panel--danger' }, h('summary', {}, 'Excluir conta'), h('p', { class: 'panel__lead' }, 'Apaga sua conta e seus dados. Não dá para desfazer.'), deleteForm),
      ),
    ),
  );
}

// ------------------------------------------------------------------ administração

async function viewAdmin() {
  const aq = state.adminQuery;
  const params = new URLSearchParams({ page: String(aq.page) });
  if (aq.q) params.set('q', aq.q);
  if (aq.status) params.set('status', aq.status);
  const seq = routeSeq;
  const data = await api(`/api/admin/users?${params}`);
  if (stale(seq)) return;
  const total = Object.values(data.counts).reduce((a, b) => a + b, 0);

  const act = async (fn, message) => {
    try {
      await fn();
      toast(message);
      refreshOutbox();
      viewAdmin();
    } catch (error) {
      toast(error.message);
    }
  };

  const search = h('input', { type: 'search', id: 'admin-search', placeholder: 'Buscar por nome ou e-mail', value: aq.q, 'aria-label': 'Buscar usuários' });
  let timer;
  search.addEventListener('input', () => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      Object.assign(aq, { q: search.value.trim(), page: 1 });
      viewAdmin().then(() => {
        const s = $('#admin-search');
        s.focus();
        s.setSelectionRange(s.value.length, s.value.length);
      });
    }, 250);
  });

  const tabs = [['', 'Todos', total], ['pending', 'Aguardando e-mail', data.counts.pending], ['active', 'Ativos', data.counts.active], ['disabled', 'Desativados', data.counts.disabled]];
  show(
    h(
      'section',
      { class: 'admin' },
      h('header', { class: 'admin__head' }, h('h1', {}, 'Usuários'), search),
      h(
        'div',
        { class: 'tabs', role: 'tablist' },
        tabs.map(([value, label, count]) =>
          h(
            'button',
            {
              type: 'button',
              role: 'tab',
              'aria-selected': String(aq.status === value),
              onclick: () => {
                Object.assign(aq, { status: value, page: 1 });
                viewAdmin();
              },
            },
            label,
            h('span', { class: 'tabs__count' }, String(count)),
          ),
        ),
      ),
      data.items.length
        ? h(
            'div',
            { class: 'table-wrap' },
            h(
              'table',
              { class: 'users' },
              h('thead', {}, h('tr', {}, ['Pessoa', 'Situação', 'Papel', 'Último acesso', 'Sessões', ''].map((t) => h('th', { scope: 'col' }, t)))),
              h(
                'tbody',
                {},
                data.items.map((u) => {
                  const self = u.id === state.user.id;
                  return h(
                    'tr',
                    { dataset: { id: u.id } },
                    h('td', { 'data-l': 'Pessoa' }, h('strong', {}, u.name), h('span', { class: 'mono' }, u.email), u.pendingEmail ? h('small', {}, `trocando para ${u.pendingEmail}`) : ''),
                    h('td', { 'data-l': 'Situação' }, h('span', { class: `status status--${u.status}` }, STATUS[u.status])),
                    h('td', { 'data-l': 'Papel' }, ROLE[u.role]),
                    h('td', { 'data-l': 'Último acesso' }, relative(u.lastLoginAt)),
                    h('td', { 'data-l': 'Sessões', class: 'num' }, String(u.sessions)),
                    h(
                      'td',
                      { class: 'actions' },
                      self
                        ? h('small', { class: 'muted' }, 'você')
                        : [
                            u.status === 'pending' ? h('button', { type: 'button', class: 'btn btn--small', onclick: () => act(() => api(`/api/admin/users/${u.id}/resend`, { method: 'POST' }), `Confirmação reenviada para ${u.email}.`) }, 'Reenviar link') : '',
                            u.status === 'active' ? h('button', { type: 'button', class: 'btn btn--small btn--danger', onclick: () => act(() => api(`/api/admin/users/${u.id}`, { method: 'PATCH', body: { status: 'disabled' } }), `${u.name} foi desativado e desconectado.`) }, 'Desativar') : '',
                            u.status === 'disabled' ? h('button', { type: 'button', class: 'btn btn--small', onclick: () => act(() => api(`/api/admin/users/${u.id}`, { method: 'PATCH', body: { status: 'active' } }), `${u.name} foi reativado.`) }, 'Reativar') : '',
                            u.status !== 'pending'
                              ? h('button', { type: 'button', class: 'btn btn--small btn--ghost', onclick: () => act(() => api(`/api/admin/users/${u.id}`, { method: 'PATCH', body: { role: u.role === 'admin' ? 'user' : 'admin' } }), u.role === 'admin' ? `${u.name} deixou de ser administrador.` : `${u.name} agora é administrador.`) }, u.role === 'admin' ? 'Tirar admin' : 'Tornar admin')
                              : '',
                          ],
                    ),
                  );
                }),
              ),
            ),
          )
        : h('p', { class: 'empty' }, 'Ninguém encontrado com esses filtros.'),
      data.pages > 1
        ? h(
            'nav',
            { class: 'pager', 'aria-label': 'Páginas' },
            h('button', { type: 'button', class: 'btn btn--small', disabled: aq.page <= 1, onclick: () => ((aq.page -= 1), viewAdmin()) }, '← Anterior'),
            h('span', {}, `Página ${aq.page} de ${data.pages}`),
            h('button', { type: 'button', class: 'btn btn--small', disabled: aq.page >= data.pages, onclick: () => ((aq.page += 1), viewAdmin()) }, 'Próxima →'),
          )
        : '',
    ),
  );
}

// ------------------------------------------------------------------ caixa de saída (desenvolvimento)

async function refreshOutbox() {
  if (!state.devOutbox) return;
  try {
    const { items } = await api('/api/dev/outbox');
    $('#outbox-count').textContent = String(items.length);
    $('#outbox-list').replaceChildren(
      ...items.map((m) =>
        h(
          'li',
          {},
          h('button', { type: 'button', class: 'outbox__item', onclick: () => openMail(m) }, h('strong', {}, m.subject), h('span', { class: 'mono' }, m.to), h('small', {}, relative(m.createdAt))),
        ),
      ),
      items.length ? '' : h('li', { class: 'empty' }, 'Nenhum e-mail ainda. Crie uma conta para ver o primeiro.'),
    );
  } catch {
    // caixa de saída é só ajuda de desenvolvimento
  }
}

/** Texto do e-mail com links clicáveis; links desta página navegam sem recarregar. */
function openMail(m) {
  const body = h('div', { class: 'outbox__text' });
  for (const line of (m.text ?? '').split('\n')) {
    const p = h('p', {});
    let last = 0;
    for (const match of line.matchAll(/https?:\/\/[^\s]+/g)) {
      p.append(line.slice(last, match.index));
      const url = match[0];
      p.append(
        h(
          'a',
          {
            href: url,
            onclick: (e) => {
              // Links das telas do Crachá abrem nesta página, mesmo que BASE_URL use outro endereço
              // (ex.: localhost × 127.0.0.1 em desenvolvimento).
              const target = new URL(url);
              if (target.origin === location.origin || INTERNAL.test(target.hash)) {
                e.preventDefault();
                closeOutbox();
                location.hash = target.hash;
              }
            },
          },
          url,
        ),
      );
      last = match.index + url.length;
    }
    p.append(line.slice(last));
    body.append(p);
  }
  const box = $('#outbox-mail');
  box.hidden = false;
  box.replaceChildren(
    h('button', { type: 'button', class: 'link', onclick: () => (box.hidden = true) }, '← Voltar'),
    h('h3', {}, m.subject),
    h('p', { class: 'mono outbox__meta' }, `Para: ${m.to} · ${formatDate(m.createdAt, { time: true })}`),
    body,
  );
}

function closeOutbox() {
  $('#outbox').hidden = true;
  $('#outbox-toggle').setAttribute('aria-expanded', 'false');
}

$('#outbox-toggle').addEventListener('click', () => {
  const open = $('#outbox').hidden;
  $('#outbox').hidden = !open;
  $('#outbox-mail').hidden = true;
  $('#outbox-toggle').setAttribute('aria-expanded', String(open));
  if (open) refreshOutbox();
});
$('#outbox-close').addEventListener('click', closeOutbox);
$('#outbox-clear').addEventListener('click', async () => {
  await api('/api/dev/outbox', { method: 'DELETE' });
  $('#outbox-mail').hidden = true;
  refreshOutbox();
});

// ------------------------------------------------------------------ rotas

$('#logout').addEventListener('click', async () => {
  await api('/api/logout', { method: 'POST' }).catch(() => {});
  state.user = null;
  updateNav();
  toast('Você saiu da conta.');
  location.hash = '#entrar';
});

async function route() {
  routeSeq += 1;
  const { view, token } = parseHash(location.hash);
  if (token) {
    // O token sai da barra de endereço (e do histórico) assim que a página o lê.
    state.tokens[view] = token;
    history.replaceState(null, '', `${location.pathname}${location.search}#${view}`);
  }
  updateNav();
  const t = token ?? state.tokens[view];
  try {
    switch (view) {
      case 'criar':
        return viewRegister();
      case 'confirme':
        return viewCheckEmail();
      case 'esqueci':
        return viewForgot();
      case 'verificar':
        return await viewVerify(t);
      case 'redefinir':
        return await viewReset(t);
      case 'confirmar-email':
        return await viewConfirmEmail(t);
      case 'conta':
        if (!state.user) return viewLogin('Entre para ver sua conta.');
        return await viewAccount();
      case 'admin':
        if (state.user?.role !== 'admin') {
          location.hash = state.user ? '#conta' : '#entrar';
          return undefined;
        }
        return await viewAdmin();
      case 'entrar':
        if (state.user) {
          location.hash = '#conta';
          return undefined;
        }
        return viewLogin();
      default:
        location.hash = state.user ? '#conta' : '#entrar';
        return undefined;
    }
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) {
      state.user = null;
      updateNav();
      return viewLogin('Sua sessão terminou. Entre de novo.');
    }
    show(badge({ title: 'Algo deu errado', lead: error.message, strip: 'Erro', tone: 'warn' }, h('button', { type: 'button', class: 'btn', onclick: () => route() }, 'Tentar de novo')));
    return undefined;
  }
}

window.addEventListener('hashchange', () => route());

async function init() {
  try {
    const health = await api('/api/health');
    state.devOutbox = health.devOutbox;
    $('#outbox-toggle').hidden = !health.devOutbox;
  } catch {
    // sem a API, a tela de erro aparece na primeira chamada
  }
  try {
    state.user = (await api('/api/me')).user;
  } catch {
    state.user = null;
  }
  await route();
  await refreshOutbox();
  document.body.dataset.state = 'ready';
}

init();

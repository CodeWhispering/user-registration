/**
 * Regras de validação compartilhadas entre o navegador e o servidor.
 * Origem: login-validation (#12 do portfólio).
 * O navegador valida para dar retorno imediato; o servidor valida de novo porque
 * nunca se deve confiar no cliente.
 *
 * Política de senha inspirada na NIST SP 800-63B: comprimento mínimo, sem regras
 * arbitrárias de composição, bloqueio de senhas comuns e de senhas que repetem o e-mail.
 */

export const PASSWORD_MIN = 10;
export const PASSWORD_MAX = 128;
export const NAME_MAX = 80;

/** Pequena lista de senhas muito comuns (amostra das mais vazadas). */
const COMMON = new Set([
  '123456789012', '1234567890', '0123456789', '1q2w3e4r5t', 'qwertyuiop', 'password123', 'password1234',
  'senha12345', 'senha123456', 'admin12345', 'iloveyou123', 'abcdefghij', 'abc1234567', 'qwerty1234',
  '1qaz2wsx3edc', 'aaaaaaaaaa', 'brasil1234', 'flamengo123', 'corinthians', 'palmeiras123', 'mudar12345',
  'trocar1234', 'naosei1234', 'minhasenha', 'minhasenha123', 'teste12345', 'welcome123', 'letmein123',
]);

// Formato que qualquer servidor de e-mail aceita, sem caracteres que quebrem um cabeçalho (<, >, vírgula, aspas).
const EMAIL = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.[a-z]{2,}$/;

/** Domínios digitados errado com frequência → sugestão. */
const DOMAIN_TYPOS = {
  'gmial.com': 'gmail.com',
  'gmai.com': 'gmail.com',
  'gmail.con': 'gmail.com',
  'gmail.co': 'gmail.com',
  'gamil.com': 'gmail.com',
  'hotmal.com': 'hotmail.com',
  'hotmail.con': 'hotmail.com',
  'hotmial.com': 'hotmail.com',
  'outlok.com': 'outlook.com',
  'outlook.con': 'outlook.com',
  'yaho.com': 'yahoo.com',
  'yahoo.com.br.br': 'yahoo.com.br',
  'uol.com': 'uol.com.br',
  'bol.com': 'bol.com.br',
};

export function normalizeEmail(email) {
  return String(email ?? '').trim().toLowerCase();
}

export function validateEmail(email) {
  const value = normalizeEmail(email);
  if (value === '') return 'Informe seu e-mail';
  if (value.length > 254 || !EMAIL.test(value) || value.includes('..') || value.split('@')[0].length > 64) return 'E-mail inválido';
  return null;
}

/** Sugere a correção de um domínio digitado errado ("ana@gmial.com" → "ana@gmail.com"). */
export function suggestEmail(email) {
  const value = normalizeEmail(email);
  const at = value.lastIndexOf('@');
  if (at < 1) return null;
  const fix = DOMAIN_TYPOS[value.slice(at + 1)];
  return fix ? `${value.slice(0, at + 1)}${fix}` : null;
}

export function validateName(name) {
  const value = String(name ?? '').trim();
  if (value.length < 2) return 'Informe seu nome';
  if (value.length > NAME_MAX) return `Nome muito longo (máximo ${NAME_MAX} caracteres)`;
  if (/[<>]/.test(value)) return 'O nome não pode conter < ou >';
  return null;
}

/** Cada regra da senha, para a lista de verificação em tempo real. */
export function passwordChecks(password, email = '') {
  const value = String(password ?? '');
  const local = normalizeEmail(email).split('@')[0];
  return {
    length: value.length >= PASSWORD_MIN && value.length <= PASSWORD_MAX,
    common: value.length > 0 && !COMMON.has(value.toLowerCase()) && !/^(.)\1+$/.test(value),
    email: value.length > 0 && !(local.length >= 3 && value.toLowerCase().includes(local)),
  };
}

export function validatePassword(password, email = '') {
  const value = String(password ?? '');
  if (value === '') return 'Crie uma senha';
  if (value.length > PASSWORD_MAX) return `Use no máximo ${PASSWORD_MAX} caracteres`;
  const checks = passwordChecks(value, email);
  if (!checks.length) return `Use pelo menos ${PASSWORD_MIN} caracteres`;
  if (!checks.common) return 'Esta senha é comum demais; escolha outra';
  if (!checks.email) return 'A senha não pode conter seu e-mail';
  return null;
}

/**
 * Estimativa simples de força (0–4) pelo tamanho e variedade, com penalidade para padrões.
 * Serve para orientar o usuário; a regra que bloqueia é validatePassword.
 */
export function passwordStrength(password) {
  const value = String(password ?? '');
  if (value.length === 0) return { score: 0, label: '' };
  let pool = 0;
  if (/[a-z]/.test(value)) pool += 26;
  if (/[A-Z]/.test(value)) pool += 26;
  if (/\d/.test(value)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(value)) pool += 32;
  let bits = value.length * Math.log2(Math.max(pool, 1));
  if (/(.)\1{2,}/.test(value)) bits *= 0.75; // repetições (aaa)
  if (/(0123|1234|2345|3456|4567|5678|6789|abcd|qwer|asdf)/i.test(value)) bits *= 0.75; // sequências
  if (COMMON.has(value.toLowerCase())) bits = Math.min(bits, 10);
  const score = bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  return { score, label: ['', 'Fraca', 'Razoável', 'Boa', 'Forte'][score], bits: Math.round(bits) };
}

export function validateRegistration({ name, email, password, confirm }) {
  const errors = {};
  const nameError = validateName(name);
  const emailError = validateEmail(email);
  const passwordError = validatePassword(password, email);
  if (nameError) errors.name = nameError;
  if (emailError) errors.email = emailError;
  if (passwordError) errors.password = passwordError;
  if (confirm !== undefined && confirm !== password) errors.confirm = 'As senhas não coincidem';
  return errors;
}

export function validateLogin({ email, password }) {
  const errors = {};
  const emailError = validateEmail(email);
  if (emailError) errors.email = emailError;
  if (!password) errors.password = 'Informe sua senha';
  else if (String(password).length > PASSWORD_MAX) errors.password = 'Senha inválida';
  return errors;
}

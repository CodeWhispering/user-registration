/** Textos e datas da interface. */

export const ACTIVITY = {
  registered: 'Conta criada',
  email_verified: 'E-mail confirmado',
  login: 'Entrou na conta',
  password_changed: 'Senha alterada',
  password_reset: 'Senha redefinida pelo link do e-mail',
  email_change_requested: 'Pediu troca de e-mail',
  email_changed: 'E-mail alterado',
  session_revoked: 'Desconectou um aparelho',
  sessions_revoked: 'Desconectou os outros aparelhos',
  disabled_by_admin: 'Conta desativada por um administrador',
  enabled_by_admin: 'Conta reativada por um administrador',
};

export const STATUS = { pending: 'Aguardando e-mail', active: 'Ativa', disabled: 'Desativada' };
export const ROLE = { user: 'Membro', admin: 'Administrador' };

export const plural = (n, one, many) => `${n.toLocaleString('pt-BR')} ${n === 1 ? one : many}`;

export function formatDate(iso, { time = false } = {}) {
  if (!iso) return '—';
  return new Date(iso).toLocaleString('pt-BR', time ? { dateStyle: 'short', timeStyle: 'short' } : { dateStyle: 'short' });
}

/** "agora", "há 5 min", "há 3 h", "há 2 dias" ou a data. */
export function relative(iso, now = Date.now()) {
  if (!iso) return '—';
  const s = Math.max(0, Math.round((now - Date.parse(iso)) / 1000));
  if (s < 60) return 'agora';
  if (s < 3600) return `há ${Math.floor(s / 60)} min`;
  if (s < 86_400) return `há ${Math.floor(s / 3600)} h`;
  if (s < 7 * 86_400) return `há ${plural(Math.floor(s / 86_400), 'dia', 'dias')}`;
  return formatDate(iso);
}

export function initials(name) {
  const words = String(name ?? '').trim().split(/\s+/).filter((w) => w && !/^(d[aeo]s?|e)$/i.test(w));
  if (!words.length) return '?';
  return ((words[0][0] ?? '') + (words.length > 1 ? words.at(-1)[0] : '')).toUpperCase();
}

/** Segundos → "1:05". */
export const clock = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;

/** Cliente da API. A sessão vai no cookie HttpOnly: a página nunca vê o token. */
export class ApiError extends Error {
  constructor(status, code, message, details, retryAfter = 0) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details ?? null;
    this.retryAfter = retryAfter;
  }
}

export async function api(path, { method = 'GET', body } = {}) {
  let res;
  try {
    res = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, 'network', 'Sem conexão com o servidor. Ele está rodando?');
  }
  if (res.status === 204) return null;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new ApiError(res.status, data.error?.code ?? 'error', data.error?.message ?? `Erro ${res.status}.`, data.error?.details, Number(res.headers.get('retry-after')) || 0);
  }
  return data;
}

/** Lê o fragmento da URL: "#verificar=abc" → { view: 'verificar', token: 'abc' }. */
export function parseHash(hash) {
  const raw = String(hash ?? '').replace(/^#/, '');
  const eq = raw.indexOf('=');
  if (eq === -1) return { view: raw, token: null };
  return { view: raw.slice(0, eq), token: raw.slice(eq + 1) || null };
}

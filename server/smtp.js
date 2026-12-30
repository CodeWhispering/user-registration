/**
 * Cliente SMTP mínimo, só com node:net e node:tls.
 *
 * Suporta TLS direto (porta 465) e STARTTLS (587), AUTH PLAIN e AUTH LOGIN, e monta a
 * mensagem MIME (texto + HTML, UTF-8). Recusa enviar usuário e senha por conexão sem
 * criptografia, a não ser que allowInsecureAuth seja ligado (servidor de teste local).
 */
import { randomBytes } from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';

export class SmtpError extends Error {
  constructor(message, code = null) {
    super(message);
    this.code = code;
  }
}

const ADDRESS = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$/;

/** Endereço simples e seguro para ir num cabeçalho (sem espaços, <, >, vírgulas ou quebras de linha). */
export function assertAddress(address) {
  if (typeof address !== 'string' || address.length > 254 || !ADDRESS.test(address)) throw new SmtpError(`Endereço de e-mail inválido: ${String(address).slice(0, 80)}`);
  return address;
}

/** Cabeçalho com acento vira "encoded-word" UTF-8 (RFC 2047), em pedaços de até 45 bytes. */
export function encodeHeader(value) {
  const text = String(value).replace(/[\r\n]+/g, ' ');
  if (/^[\x20-\x7e]*$/.test(text)) return text;
  const chunks = [];
  let current = '';
  for (const char of text) {
    if (Buffer.byteLength(current + char) > 45) {
      chunks.push(current);
      current = '';
    }
    current += char;
  }
  chunks.push(current);
  return chunks.map((c) => `=?UTF-8?B?${Buffer.from(c).toString('base64')}?=`).join('\r\n ');
}

/** { name, address } ou "a@b" → "Nome <a@b>". */
export function formatAddress(input) {
  const { name = '', address } = typeof input === 'string' ? { address: input } : input;
  assertAddress(address);
  if (!name) return address;
  const display = /^[\x20-\x7e]*$/.test(name) ? `"${name.replace(/[\\"]/g, '\\$&').replace(/[\r\n]/g, ' ')}"` : encodeHeader(name);
  return `${display} <${address}>`;
}

const wrap76 = (b64) => b64.replace(/.{1,76}/g, '$&\r\n').trimEnd();

/** Data no formato RFC 5322: "Thu, 03 Dec 2026 21:00:00 +0000". */
export const rfcDate = (date) => date.toUTCString().replace('GMT', '+0000');

/**
 * Monta a mensagem completa (cabeçalhos + corpo MIME) com CRLF.
 * @param {{ from: object|string, to: string, subject: string, text: string, html?: string, date?: Date, headers?: object }} m
 */
export function buildMessage({ from, to, subject, text, html, date = new Date(), headers = {} }) {
  const fromAddress = typeof from === 'string' ? from : from.address;
  const domain = assertAddress(fromAddress).split('@')[1];
  const messageId = `<${randomBytes(12).toString('hex')}@${domain}>`;
  const lines = [`From: ${formatAddress(from)}`, `To: ${formatAddress(to)}`, `Subject: ${encodeHeader(subject)}`, `Date: ${rfcDate(date)}`, `Message-ID: ${messageId}`, 'MIME-Version: 1.0'];
  for (const [key, value] of Object.entries(headers)) {
    if (!/^[A-Za-z][A-Za-z0-9-]*$/.test(key)) throw new SmtpError(`Cabeçalho inválido: ${key}`);
    lines.push(`${key}: ${encodeHeader(value)}`);
  }
  const part = (type, body) => [`Content-Type: ${type}; charset=utf-8`, 'Content-Transfer-Encoding: base64', '', wrap76(Buffer.from(body).toString('base64'))].join('\r\n');
  if (html) {
    const boundary = `b_${randomBytes(12).toString('hex')}`;
    lines.push(`Content-Type: multipart/alternative; boundary="${boundary}"`, '', `--${boundary}`, part('text/plain', text), `--${boundary}`, part('text/html', html), `--${boundary}--`);
  } else {
    lines.push(part('text/plain', text));
  }
  return { messageId, raw: `${lines.join('\r\n')}\r\n` };
}

/** Linhas que começam com "." ganham outro "." (RFC 5321, 4.5.2). */
export const dotStuff = (raw) => raw.replace(/^\./gm, '..');

/** Lê respostas SMTP (inclusive as de várias linhas "250-...") de um socket que pode ser trocado por TLS. */
function createReader(socket, timeoutMs) {
  let buffer = '';
  let waiting = null;
  let failure = null;
  const current = { socket };

  const fail = (error) => {
    failure ??= error;
    if (waiting) {
      waiting.reject(failure);
      waiting = null;
    }
  };
  const tryResolve = () => {
    if (!waiting) return;
    const lines = buffer.split('\r\n');
    for (let i = 0; i < lines.length - 1; i += 1) {
      if (/^\d{3} /.test(lines[i]) || /^\d{3}$/.test(lines[i])) {
        const response = lines.slice(0, i + 1);
        buffer = lines.slice(i + 1).join('\r\n');
        const code = Number(response.at(-1).slice(0, 3));
        const resolve = waiting.resolve;
        waiting = null;
        resolve({ code, lines: response.map((l) => l.slice(4)), text: response.join('\n') });
        return;
      }
    }
  };
  let detachCurrent = () => {};
  const attach = (s) => {
    const onData = (chunk) => {
      buffer += chunk.toString('latin1'); // respostas SMTP são ASCII
      tryResolve();
    };
    const onError = (error) => fail(error instanceof SmtpError ? error : new SmtpError(`Falha na conexão SMTP: ${error.message}`, error.code));
    const onClose = () => fail(new SmtpError('O servidor SMTP fechou a conexão.', 'closed'));
    const onTimeout = () => s.destroy(new SmtpError('O servidor SMTP não respondeu a tempo.', 'timeout'));
    s.setTimeout(timeoutMs, onTimeout);
    s.on('data', onData);
    s.on('error', onError);
    s.on('close', onClose);
    detachCurrent = () => {
      s.setTimeout(0);
      s.off('timeout', onTimeout);
      s.off('data', onData);
      s.off('error', onError);
      s.off('close', onClose);
    };
  };
  attach(socket);

  return {
    read() {
      if (failure) return Promise.reject(failure);
      return new Promise((resolve, reject) => {
        waiting = { resolve, reject };
        tryResolve();
      });
    },
    write(line) {
      current.socket.write(line);
    },
    /** Solta o socket atual (só os nossos listeners) para ele ser embrulhado em TLS. */
    detach() {
      detachCurrent();
      return current.socket;
    },
    attach(next) {
      current.socket = next;
      attach(next);
    },
    get socket() {
      return current.socket;
    },
  };
}

/**
 * Envia uma mensagem.
 * @param {{ host: string, port?: number, secure?: boolean, user?: string, pass?: string, name?: string, timeoutMs?: number, allowInsecureAuth?: boolean, tls?: object }} config
 * @param {{ from: object|string, to: string, subject: string, text: string, html?: string }} message
 * @returns {Promise<{ messageId: string, response: string }>}
 */
export async function sendMail(config, message) {
  const { host, port = 587, secure = port === 465, user = '', pass = '', name = 'localhost', timeoutMs = 15_000, allowInsecureAuth = false } = config;
  if (!host) throw new SmtpError('SMTP_HOST não configurado.');
  const { messageId, raw } = buildMessage(message);
  const fromAddress = typeof message.from === 'string' ? message.from : message.from.address;

  const socket = secure ? tls.connect({ host, port, servername: host, ...config.tls }) : net.connect({ host, port });
  const reader = createReader(socket, timeoutMs);
  const expect = async (codes, step) => {
    const res = await reader.read();
    if (!codes.includes(res.code)) throw new SmtpError(`SMTP recusou ${step}: ${res.text}`, res.code);
    return res;
  };
  const command = (line, codes, step = line.split(' ')[0]) => {
    reader.write(`${line}\r\n`);
    return expect(codes, step);
  };

  try {
    await expect([220], 'a conexão');
    let ehlo = await command(`EHLO ${name}`, [250]);
    let encrypted = secure;
    if (!secure && ehlo.lines.some((l) => /^STARTTLS\b/i.test(l))) {
      await command('STARTTLS', [220]);
      const plain = reader.detach();
      const secureSocket = tls.connect({ socket: plain, servername: host, ...config.tls });
      reader.attach(secureSocket);
      await new Promise((resolve, reject) => {
        secureSocket.once('secureConnect', resolve);
        secureSocket.once('error', reject);
      });
      encrypted = true;
      ehlo = await command(`EHLO ${name}`, [250]);
    }
    if (user) {
      if (!encrypted && !allowInsecureAuth) throw new SmtpError('O servidor não oferece STARTTLS: a senha não será enviada sem criptografia. Use a porta 465 (SMTP_SECURE=true) ou outro servidor.', 'insecure');
      const auth = ehlo.lines.find((l) => /^AUTH\b/i.test(l)) ?? '';
      if (/\bPLAIN\b/i.test(auth)) {
        await command(`AUTH PLAIN ${Buffer.from(`\0${user}\0${pass}`).toString('base64')}`, [235], 'o login (AUTH PLAIN)');
      } else if (/\bLOGIN\b/i.test(auth)) {
        await command('AUTH LOGIN', [334], 'o login (AUTH LOGIN)');
        await command(Buffer.from(user).toString('base64'), [334], 'o usuário');
        await command(Buffer.from(pass).toString('base64'), [235], 'a senha');
      } else {
        throw new SmtpError('O servidor não oferece AUTH PLAIN nem AUTH LOGIN.', 'auth');
      }
    }
    await command(`MAIL FROM:<${assertAddress(fromAddress)}>`, [250], 'o remetente');
    await command(`RCPT TO:<${assertAddress(message.to)}>`, [250, 251], 'o destinatário');
    await command('DATA', [354]);
    reader.write(`${dotStuff(raw)}.\r\n`);
    const done = await expect([250], 'a mensagem');
    reader.write('QUIT\r\n');
    return { messageId, response: done.text };
  } finally {
    reader.socket.end();
    reader.socket.destroy();
  }
}

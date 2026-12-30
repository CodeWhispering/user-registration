import { afterEach, describe, expect, it } from 'vitest';
import { SmtpError, buildMessage, dotStuff, encodeHeader, formatAddress, sendMail } from '../server/smtp.js';
import { TEST_CERT, startFakeSmtp } from './helpers/fake-smtp.js';

const decodePart = (data, type) => {
  const m = new RegExp(`Content-Type: ${type}; charset=utf-8\\r\\nContent-Transfer-Encoding: base64\\r\\n\\r\\n([A-Za-z0-9+/=\\r\\n]+?)\\r\\n(?:--|$)`).exec(data);
  return m ? Buffer.from(m[1].replace(/\r\n/g, ''), 'base64').toString() : null;
};

const message = {
  from: { name: 'Crachá', address: 'nao-responda@cracha.dev' },
  to: 'ana@exemplo.com.br',
  subject: 'Confirme seu e-mail — Crachá',
  text: 'Olá, Ana!\n.linha que começa com ponto\nFim.',
  html: '<p>Olá, <b>Ana</b>!</p>',
};

describe('mensagem MIME', () => {
  it('codifica cabeçalhos com acento e longos', () => {
    expect(encodeHeader('Hello')).toBe('Hello');
    expect(encodeHeader('Olá')).toBe('=?UTF-8?B?T2zDoQ==?=');
    const long = encodeHeader('Confirmação de cadastro — ação necessária para ativar sua conta no Crachá');
    for (const line of long.split('\r\n ')) expect(line.length).toBeLessThanOrEqual(76);
    expect(encodeHeader('linha\r\nBcc: x@y.com')).toBe('linha Bcc: x@y.com');
  });

  it('formata endereços e bloqueia injeção de cabeçalho', () => {
    expect(formatAddress({ name: 'Ana "A" Souza', address: 'ana@x.com' })).toBe('"Ana \\"A\\" Souza" <ana@x.com>');
    expect(formatAddress({ name: 'João', address: 'joao@x.com' })).toBe('=?UTF-8?B?Sm/Do28=?= <joao@x.com>');
    for (const bad of ['ana@x.com\r\nBcc: y@z.com', 'Ana <ana@x.com>', 'ana@x', 'a b@x.com', 'ana@x.com,b@y.com']) {
      expect(() => formatAddress(bad), bad).toThrow(SmtpError);
    }
  });

  it('monta texto e HTML em multipart/alternative', () => {
    const { raw, messageId } = buildMessage({ ...message, date: new Date('2026-12-03T21:00:00Z') });
    expect(messageId).toMatch(/^<[0-9a-f]{24}@cracha\.dev>$/);
    expect(raw).toContain('From: =?UTF-8?B?Q3JhY2jDoQ==?= <nao-responda@cracha.dev>\r\n');
    expect(raw).toContain('Date: Thu, 03 Dec 2026 21:00:00 +0000\r\n');
    expect(raw).toMatch(/Content-Type: multipart\/alternative; boundary="b_[0-9a-f]{24}"/);
    expect(decodePart(raw, 'text/plain')).toBe(message.text);
    expect(decodePart(raw, 'text/html')).toBe(message.html);
    expect(raw.split('\r\n').every((l) => l.length <= 998)).toBe(true);
    expect(dotStuff('a\r\n.b\r\n..c')).toBe('a\r\n..b\r\n...c');
  });
});

describe('envio', () => {
  let smtp;
  afterEach(() => smtp?.close());
  const trust = { tls: { ca: TEST_CERT } };

  it('STARTTLS + AUTH PLAIN', async () => {
    smtp = await startFakeSmtp({ mode: 'starttls', auth: 'PLAIN' });
    const result = await sendMail({ host: 'localhost', port: smtp.port, user: 'app', pass: 'segredo', ...trust }, message);
    expect(result.response).toMatch(/^250 /);
    expect(smtp.messages).toHaveLength(1);
    const [m] = smtp.messages;
    expect(m).toMatchObject({ from: 'nao-responda@cracha.dev', to: ['ana@exemplo.com.br'], user: 'app', encrypted: true });
    expect(m.data).toContain(`Message-ID: ${result.messageId}`);
    expect(decodePart(m.data, 'text/plain')).toBe(message.text);
  });

  it('TLS direto (porta 465) + AUTH LOGIN', async () => {
    smtp = await startFakeSmtp({ mode: 'implicit', auth: 'LOGIN' });
    await sendMail({ host: 'localhost', port: smtp.port, secure: true, user: 'app', pass: 'segredo', ...trust }, message);
    expect(smtp.messages[0]).toMatchObject({ user: 'app', encrypted: true });
  });

  it('recusa certificado não confiável', async () => {
    smtp = await startFakeSmtp({ mode: 'starttls' });
    await expect(sendMail({ host: 'localhost', port: smtp.port, user: 'app', pass: 'segredo' }, message)).rejects.toThrow(/certificate/i);
    expect(smtp.messages).toHaveLength(0);
  });

  it('não manda senha sem criptografia', async () => {
    smtp = await startFakeSmtp({ mode: 'plain' });
    await expect(sendMail({ host: '127.0.0.1', port: smtp.port, user: 'app', pass: 'segredo' }, message)).rejects.toMatchObject({ code: 'insecure' });
    await sendMail({ host: '127.0.0.1', port: smtp.port, user: 'app', pass: 'segredo', allowInsecureAuth: true }, message);
    expect(smtp.messages).toHaveLength(1);
  });

  it('servidor sem autenticação (relay local)', async () => {
    smtp = await startFakeSmtp({ mode: 'plain', auth: null });
    await sendMail({ host: '127.0.0.1', port: smtp.port }, message);
    expect(smtp.messages[0]).toMatchObject({ encrypted: false, user: null });
  });

  it('explica senha errada, destinatário recusado e servidor fora do ar', async () => {
    smtp = await startFakeSmtp({ mode: 'starttls' });
    await expect(sendMail({ host: 'localhost', port: smtp.port, user: 'app', pass: 'errada', ...trust }, message)).rejects.toMatchObject({ code: 535, message: expect.stringContaining('o login (AUTH PLAIN)') });
    await smtp.close();
    smtp = await startFakeSmtp({ mode: 'plain', auth: null, rejectRcpt: true });
    await expect(sendMail({ host: '127.0.0.1', port: smtp.port }, message)).rejects.toMatchObject({ code: 550 });
    await smtp.close();
    const port = smtp.port;
    smtp = null;
    await expect(sendMail({ host: '127.0.0.1', port, timeoutMs: 2000 }, message)).rejects.toThrow(/Falha na conexão SMTP|fechou/);
  });
});

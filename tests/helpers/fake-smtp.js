/**
 * Servidor SMTP falso para os testes: fala o protocolo de verdade (EHLO, STARTTLS, AUTH,
 * MAIL, RCPT, DATA) e guarda o que recebeu. O certificado em tests/fixtures é autoassinado,
 * só para localhost, e existe apenas para estes testes.
 */
import { readFileSync } from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';

const fixture = (name) => readFileSync(new URL(`../fixtures/${name}`, import.meta.url));
export const TEST_CERT = fixture('smtp-test-only.crt');
const TEST_KEY = fixture('smtp-test-only.key');

/**
 * @param {{ mode?: 'plain'|'starttls'|'implicit', auth?: 'PLAIN'|'LOGIN'|null, user?: string, pass?: string, rejectRcpt?: boolean, silent?: boolean }} [options]
 */
export async function startFakeSmtp({ mode = 'starttls', auth = 'PLAIN', user = 'app', pass = 'segredo', rejectRcpt = false, silent = false } = {}) {
  const messages = [];
  const secureContext = tls.createSecureContext({ key: TEST_KEY, cert: TEST_CERT });

  function session(socket, { encrypted }) {
    let buffer = '';
    let state = 'command';
    let mail = { from: null, to: [], data: '', user: null, encrypted };
    let loginStep = null;
    let pendingUser = null;
    const send = (line) => socket.write(`${line}\r\n`);
    const ehlo = () => {
      const lines = ['localhost olá'];
      if (mode === 'starttls' && !encrypted) lines.push('STARTTLS');
      if (auth) lines.push(`AUTH ${auth}`);
      lines.push('8BITMIME');
      lines.forEach((l, i) => send(`250${i === lines.length - 1 ? ' ' : '-'}${l}`));
    };

    const onLine = (line) => {
      if (state === 'data') {
        if (line === '.') {
          state = 'command';
          messages.push({ ...mail, data: mail.data.replace(/^\.\./gm, '.') });
          mail = { from: null, to: [], data: '', user: mail.user, encrypted };
          return send('250 2.0.0 Ok: queued');
        }
        mail.data += `${line}\r\n`;
        return undefined;
      }
      if (loginStep === 'user') {
        pendingUser = Buffer.from(line, 'base64').toString();
        loginStep = 'pass';
        return send('334 UGFzc3dvcmQ6');
      }
      if (loginStep === 'pass') {
        loginStep = null;
        const ok = pendingUser === user && Buffer.from(line, 'base64').toString() === pass;
        if (ok) mail.user = pendingUser;
        return send(ok ? '235 2.7.0 Authentication successful' : '535 5.7.8 Authentication failed');
      }
      const [verb] = line.split(' ');
      switch (verb.toUpperCase()) {
        case 'EHLO':
          return ehlo();
        case 'STARTTLS': {
          send('220 2.0.0 Ready to start TLS');
          socket.removeAllListeners('data');
          const secure = new tls.TLSSocket(socket, { isServer: true, secureContext });
          return session(secure, { encrypted: true });
        }
        case 'AUTH': {
          const [, type, data] = line.split(' ');
          if (type === 'PLAIN') {
            const [, u, p] = Buffer.from(data ?? '', 'base64').toString().split('\0');
            const ok = u === user && p === pass;
            if (ok) mail.user = u;
            return send(ok ? '235 2.7.0 Authentication successful' : '535 5.7.8 Authentication failed');
          }
          loginStep = 'user';
          return send('334 VXNlcm5hbWU6');
        }
        case 'MAIL':
          if (auth && !mail.user) return send('530 5.7.0 Authentication required');
          mail.from = /<(.*)>/.exec(line)[1];
          return send('250 2.1.0 Ok');
        case 'RCPT':
          if (rejectRcpt) return send('550 5.1.1 Mailbox unavailable');
          mail.to.push(/<(.*)>/.exec(line)[1]);
          return send('250 2.1.5 Ok');
        case 'DATA':
          state = 'data';
          return send('354 End data with <CR><LF>.<CR><LF>');
        case 'QUIT':
          send('221 2.0.0 Bye');
          return socket.end();
        default:
          return send('502 5.5.2 Command not recognized');
      }
    };

    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      let index;
      while ((index = buffer.indexOf('\r\n')) !== -1) {
        const line = buffer.slice(0, index);
        buffer = buffer.slice(index + 2);
        onLine(line);
        if (line.toUpperCase() === 'STARTTLS') return; // o resto chega pelo socket TLS
      }
    });
    socket.on('error', () => {});
    if (!encrypted || mode === 'implicit') send('220 localhost ESMTP teste');
  }

  const server = mode === 'implicit' ? tls.createServer({ key: TEST_KEY, cert: TEST_CERT }, (s) => session(s, { encrypted: true })) : net.createServer((s) => session(s, { encrypted: false }));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  if (!silent) server.on('error', () => {});
  return {
    port: server.address().port,
    messages,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

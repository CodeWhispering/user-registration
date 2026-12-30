/**
 * E-mails da conta: modelos (texto + HTML) e o envio.
 *
 * Modos (MAIL_MODE):
 * - "outbox": não envia; guarda a mensagem inteira na caixa de saída do banco, que a página
 *   mostra em desenvolvimento. É o padrão, para testar o fluxo todo sem servidor de e-mail.
 * - "smtp": envia pelo servidor SMTP configurado. Na caixa de saída fica só o registro
 *   (destinatário, assunto, situação), sem o corpo: o link com o token não fica no banco.
 * - "console": como "outbox", e também escreve o texto no terminal do servidor.
 *
 * O envio acontece em segundo plano: a resposta HTTP não espera o SMTP, então o tempo de
 * resposta não denuncia se um e-mail está cadastrado.
 */
import { sendMail } from './smtp.js';

export const MAIL_MODES = ['outbox', 'smtp', 'console'];

const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

/** Monta texto e HTML a partir de parágrafos e de um botão opcional. */
function compose({ appName, greeting, paragraphs, action, footer }) {
  const text = [greeting, '', ...paragraphs.flatMap((p) => [p, '']), ...(action ? [`${action.label}: ${action.url}`, ''] : []), footer ?? `— ${appName}`].join('\n');
  const button = action
    ? `<p style="margin:28px 0"><a href="${escapeHtml(action.url)}" style="background:#14532d;color:#fff;padding:12px 22px;border-radius:8px;text-decoration:none;font-weight:600">${escapeHtml(action.label)}</a></p><p style="font-size:13px;color:#555">Se o botão não funcionar, copie este endereço no navegador:<br><span style="word-break:break-all">${escapeHtml(action.url)}</span></p>`
    : '';
  const html = `<!doctype html><html lang="pt-BR"><body style="margin:0;background:#f4f1ea;padding:24px;font-family:Arial,Helvetica,sans-serif;color:#1c1c1c"><div style="max-width:520px;margin:0 auto;background:#fff;border-radius:12px;padding:32px"><p style="font-weight:700;letter-spacing:.02em;color:#14532d;margin:0 0 20px">${escapeHtml(appName)}</p><p>${escapeHtml(greeting)}</p>${paragraphs.map((p) => `<p style="line-height:1.55">${escapeHtml(p)}</p>`).join('')}${button}<p style="font-size:13px;color:#555;margin-top:28px">${escapeHtml(footer ?? `— ${appName}`)}</p></div></body></html>`;
  return { text, html };
}

const firstName = (name) => String(name ?? '').trim().split(/\s+/)[0] || 'olá';

/** Modelos. Cada um devolve { subject, text, html }. */
export function templates(appName) {
  const hi = (name) => `Olá, ${firstName(name)}!`;
  const ignore = 'Se não foi você, pode ignorar esta mensagem: nada muda na sua conta.';
  return {
    verify: ({ name, url, hours }) => ({
      subject: `Confirme seu e-mail — ${appName}`,
      ...compose({ appName, greeting: hi(name), paragraphs: [`Falta só confirmar seu e-mail para ativar sua conta no ${appName}.`, `O link vale por ${hours} horas e funciona uma vez.`, ignore], action: { label: 'Confirmar e-mail', url } }),
    }),
    alreadyRegistered: ({ name, loginUrl, resetUrl }) => ({
      subject: `Tentativa de cadastro com seu e-mail — ${appName}`,
      ...compose({
        appName,
        greeting: hi(name),
        paragraphs: ['Alguém tentou criar uma conta com este e-mail, mas você já tem cadastro.', `Para entrar: ${loginUrl}`, `Esqueceu a senha? ${resetUrl}`, 'Se não foi você, nada foi alterado.'],
      }),
    }),
    reset: ({ name, url, minutes }) => ({
      subject: `Redefinir sua senha — ${appName}`,
      ...compose({ appName, greeting: hi(name), paragraphs: [`Recebemos um pedido para redefinir a senha da sua conta.`, `O link vale por ${minutes} minutos e funciona uma vez. Ao trocar a senha, todos os aparelhos conectados saem da conta.`, ignore], action: { label: 'Criar nova senha', url } }),
    }),
    passwordChanged: ({ name, when }) => ({
      subject: `Sua senha foi alterada — ${appName}`,
      ...compose({ appName, greeting: hi(name), paragraphs: [`A senha da sua conta foi alterada em ${when}.`, 'Se não foi você, use "Esqueci minha senha" agora para recuperar o acesso.'] }),
    }),
    emailChangeConfirm: ({ name, url, email, hours }) => ({
      subject: `Confirme seu novo e-mail — ${appName}`,
      ...compose({ appName, greeting: hi(name), paragraphs: [`Você pediu para usar ${email} na sua conta.`, `Confirme pelo link abaixo (vale por ${hours} horas). Até lá, o e-mail antigo continua valendo.`, ignore], action: { label: 'Confirmar novo e-mail', url } }),
    }),
    emailChangeNotice: ({ name, email }) => ({
      subject: `Pedido de troca de e-mail — ${appName}`,
      ...compose({ appName, greeting: hi(name), paragraphs: [`Foi pedida a troca do e-mail da sua conta para ${email}.`, 'A troca só acontece depois da confirmação no novo endereço. Se não foi você, troque sua senha e cancele o pedido na página da conta.'] }),
    }),
    emailTaken: ({ url }) => ({
      subject: `Este e-mail já tem conta — ${appName}`,
      ...compose({ appName, greeting: 'Olá!', paragraphs: [`Alguém pediu para usar este endereço numa conta do ${appName}, mas ele já pertence a outra conta.`, `Se a conta é sua, entre por aqui: ${url}`, 'Se não foi você, pode ignorar.'] }),
    }),
    accountDeleted: ({ name }) => ({
      subject: `Sua conta foi excluída — ${appName}`,
      ...compose({ appName, greeting: hi(name), paragraphs: ['Sua conta e seus dados foram excluídos.', 'Se quiser voltar, é só criar uma nova conta.'] }),
    }),
  };
}

/**
 * @param {{ mode?: string, smtp?: object, from: { name?: string, address: string }, outbox: { add: Function, mark: Function }, log?: Function }} options
 * outbox.add(entry) → id; outbox.mark(id, { status, error?, messageId? })
 */
export function createMailer({ mode = 'outbox', smtp = {}, from, outbox, log = console.log, send = sendMail }) {
  if (!MAIL_MODES.includes(mode)) throw new Error(`MAIL_MODE inválido: ${mode}. Use ${MAIL_MODES.join(', ')}.`);
  const pending = new Set();

  function deliver(purpose, to, message) {
    const keepBody = mode !== 'smtp';
    const id = outbox.add({ purpose, to, subject: message.subject, text: keepBody ? message.text : null, html: keepBody ? message.html : null, status: mode === 'smtp' ? 'queued' : 'stored' });
    if (mode === 'console') log(`\n✉  Para: ${to}\n   Assunto: ${message.subject}\n\n${message.text.replace(/^/gm, '   ')}\n`);
    if (mode !== 'smtp') return;
    const job = send(smtp, { from, to, ...message })
      .then((r) => outbox.mark(id, { status: 'sent', messageId: r.messageId }))
      .catch((error) => {
        outbox.mark(id, { status: 'failed', error: error.message });
        log(`Falha ao enviar e-mail para ${to}: ${error.message}`);
      })
      .finally(() => pending.delete(job));
    pending.add(job);
  }

  return {
    mode,
    deliver,
    /** Espera os envios em andamento (testes e desligamento do servidor). */
    idle: () => Promise.allSettled([...pending]),
  };
}

/**
 * Sobe o Crachá real (SQLite em memória, e-mails na caixa de saída) para os testes de interface.
 * Roda em processo separado porque o ambiente jsdom não carrega node:sqlite.
 */
process.emitWarning = () => {};
const { createAccounts } = await import('../../server/accounts.js');
const { createMailer, templates } = await import('../../server/mail.js');
const { createRegistrationServer } = await import('../../server/app.js');

const accounts = createAccounts({ file: ':memory:', baseUrl: 'http://cracha.test', mail: templates('Crachá'), adminEmail: 'admin@cracha.test', scrypt: { N: 1024, r: 8, p: 1, keylen: 64 } });
accounts.setMailer(createMailer({ mode: 'outbox', from: { name: 'Crachá', address: 'nao-responda@cracha.test' }, outbox: accounts.outbox }));
const server = createRegistrationServer({ accounts, mailMode: 'outbox', rateLimit: { limit: 10_000, windowMs: 60_000 }, emailLimit: { limit: 1000, windowMs: 60_000 } });
server.listen(0, '127.0.0.1', () => console.log(`PORT=${server.address().port}`));
process.on('SIGTERM', () => server.close(() => process.exit(0)));

// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { parseHash } from '../src/lib/api.js';
import { clock, initials, plural, relative } from '../src/lib/format.js';
import { spawnTestServer } from './helpers/spawn-server.js';

const nodeFetch = globalThis.fetch;
const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
const type = (selector, value) => {
  const input = $(selector);
  input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
};
const submit = () => $('#stage form').dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
/** Navega e espera o hashchange natural (como no navegador). */
const go = (hash) =>
  new Promise((resolve) => {
    window.addEventListener('hashchange', () => setTimeout(resolve), { once: true });
    location.hash = hash;
  });
let server;
let cookie = '';

/** Último e-mail da caixa de saída para um endereço. */
async function lastMail(to) {
  const { items } = await (await nodeFetch(`${server.base}/api/dev/outbox`)).json();
  const m = items.find((x) => x.to === to);
  return { ...m, link: /http:\/\/cracha\.test\/(#[\w=-]+)/.exec(m.text)?.[1] };
}

describe('funções da interface', () => {
  it('lê o fragmento, formata tempos e iniciais', () => {
    expect(parseHash('#verificar=abc_123')).toEqual({ view: 'verificar', token: 'abc_123' });
    expect(parseHash('#conta')).toEqual({ view: 'conta', token: null });
    expect(relative('2026-12-03T12:55:00Z', Date.parse('2026-12-03T13:00:00Z'))).toBe('há 5 min');
    expect(relative('2026-12-01T13:00:00Z', Date.parse('2026-12-03T13:00:00Z'))).toBe('há 2 dias');
    expect(initials('Maria da Silva')).toBe('MS');
    expect(clock(65)).toBe('1:05');
    expect(plural(1, 'aparelho', 'aparelhos')).toBe('1 aparelho');
  });
});

describe('página', () => {
  beforeAll(async () => {
    server = await spawnTestServer(path.resolve(__dirname, 'helpers/test-server.mjs'));
    // O jsdom não guarda cookies HttpOnly entre fetches: o teste faz esse papel do navegador.
    globalThis.fetch = async (p, init = {}) => {
      const res = await nodeFetch(server.base + p, { ...init, headers: { ...init.headers, ...(cookie ? { Cookie: cookie } : {}) } });
      const set = res.headers.get('set-cookie');
      if (set) cookie = set.split(';')[0].endsWith('=') ? '' : set.split(';')[0];
      return res;
    };
    document.documentElement.innerHTML = readFileSync(path.resolve(__dirname, '../index.html'), 'utf8').replace(/<script[\s\S]*?<\/script>/g, '');
    await import('../src/main.js');
    await vi.waitFor(() => expect(document.body.dataset.state).toBe('ready'));
  });
  afterAll(() => server?.stop());

  it('abre em "Entrar" com a caixa de saída de desenvolvimento', () => {
    expect($('.badge__title').textContent).toBe('Entrar');
    expect($('.badge__strip').textContent).toBe('Visitante');
    expect($('#outbox-toggle').hidden).toBe(false);
    expect($('#nav').hidden).toBe(true);
  });

  it('cadastro: valida no navegador, mostra as regras da senha e manda para "Confira seu e-mail"', async () => {
    await go('#criar');
    await vi.waitFor(() => expect($('.badge__title').textContent).toBe('Criar conta'));
    submit();
    expect($('[data-error="name"]').textContent).toBe('Informe seu nome');
    expect($('[data-error="acceptTerms"]').textContent).toBe('É preciso aceitar os termos de uso.');
    type('#f-name', 'Ana Souza');
    type('#f-email', 'ana.souza@gmial.com');
    $('#f-email').dispatchEvent(new Event('blur'));
    expect($('.suggest').textContent).toBe('Você quis dizer ana.souza@gmail.com?');
    $('.suggest .link').click();
    expect($('#f-email').value).toBe('ana.souza@gmail.com');
    type('#f-password', 'ana.souza123');
    expect($$('.rules li.is-ok').map((li) => li.dataset.rule)).toEqual(['length', 'common']);
    type('#f-password', 'Cerejeira-azul-no-quintal');
    expect($$('.rules li.is-ok')).toHaveLength(3);
    expect($('.meter').dataset.score).toBe('4');
    $('#f-acceptTerms').checked = true;
    submit();
    await vi.waitFor(() => expect($('.badge__title').textContent).toBe('Confira seu e-mail'));
    expect($('.mail-sent strong').textContent).toBe('ana.souza@gmail.com');
    await vi.waitFor(() => expect($('#outbox-count').textContent).toBe('1'));
  });

  it('link do e-mail: tira o token da URL, exige a senha do cadastro e entra', async () => {
    const mail = await lastMail('ana.souza@gmail.com');
    $('#outbox-toggle').click();
    await vi.waitFor(() => expect($$('.outbox__item')).toHaveLength(1));
    $('.outbox__item').click();
    expect($('.outbox__mail h3').textContent).toBe('Confirme seu e-mail — Crachá');
    $('.outbox__text a').click(); // link de outro endereço (BASE_URL), mas é uma tela do Crachá: abre aqui
    await vi.waitFor(() => expect($('.mail-sent')?.textContent).toMatch(/Confirmando a conta de an••••••a@gmail\.com/));
    expect(location.hash).toBe('#verificar');
    expect($('#outbox').hidden).toBe(true);
    expect(mail.link).toMatch(/^#verificar=/);

    type('#f-password', 'chute-errado-123');
    submit();
    await vi.waitFor(() => expect($('.form-msg').textContent).toBe('Essa não é a senha criada no cadastro. Se não lembra dela, use "Esqueci minha senha". (4 tentativas)'));
    type('#f-password', 'Cerejeira-azul-no-quintal');
    submit();
    await vi.waitFor(() => expect($('.badge__name')?.textContent).toBe('Ana Souza'));
    expect($('.badge__strip').textContent).toBe('Membro');
    expect($('#nav').hidden).toBe(false);
    expect($('#nav-admin').hidden).toBe(true);
    expect($('#toast').textContent).toBe('E-mail confirmado. Bem-vindo(a) ao Crachá!');
  });

  it('conta: nome, aparelhos, atividade e troca de senha', async () => {
    expect($$('.sessions li')).toHaveLength(1);
    expect($('.sessions .chip').textContent).toBe('este aparelho');
    expect($$('.activity li span').map((s) => s.textContent)).toEqual(['E-mail confirmado', 'Conta criada']);
    const nameForm = $$('.panel form')[0];
    $('input', nameForm).value = 'Ana Clara Souza';
    nameForm.dispatchEvent(new Event('submit', { cancelable: true }));
    await vi.waitFor(() => expect($('.badge__name').textContent).toBe('Ana Clara Souza'));

    const pwForm = $$('.panel form')[2];
    $('[name="currentPassword"]', pwForm).value = 'senha-que-nao-e';
    $('[name="newPassword"]', pwForm).value = 'Girassol-sob-a-chuva';
    pwForm.dispatchEvent(new Event('submit', { cancelable: true }));
    await vi.waitFor(() => expect($('[data-error="currentPassword"]', pwForm).textContent).toBe('Senha incorreta.'));
    $('[name="currentPassword"]', pwForm).value = 'Cerejeira-azul-no-quintal';
    pwForm.dispatchEvent(new Event('submit', { cancelable: true }));
    await vi.waitFor(() => expect($('#toast').textContent).toBe('Senha trocada.'));
  });

  it('troca de e-mail fica pendente e pode ser cancelada', async () => {
    const form = $$('.panel form')[1];
    $('[name="newEmail"]', form).value = 'ana.clara@gmail.com';
    $('[name="password"]', form).value = 'Girassol-sob-a-chuva';
    form.dispatchEvent(new Event('submit', { cancelable: true }));
    await vi.waitFor(() => expect($('.pending')?.textContent).toContain('ana.clara@gmail.com'));
    expect((await lastMail('ana.souza@gmail.com')).subject).toBe('Pedido de troca de e-mail — Crachá');
    $('#cancel-email').click();
    await vi.waitFor(() => expect($('.pending')).toBeNull());
  });

  it('sair e entrar: senha errada mostra as tentativas restantes', async () => {
    $('#logout').click();
    await vi.waitFor(() => expect($('.badge__title')?.textContent).toBe('Entrar'));
    expect($('#nav').hidden).toBe(true);
    type('#f-email', 'ana.souza@gmail.com');
    type('#f-password', 'Cerejeira-azul-no-quintal');
    submit();
    await vi.waitFor(() => expect($('.form-msg').textContent).toBe('E-mail ou senha incorretos. 4 tentativas restantes antes do bloqueio.'));
    type('#f-password', 'Girassol-sob-a-chuva');
    submit();
    await vi.waitFor(() => expect($('.badge__name')?.textContent).toBe('Ana Clara Souza'));
    $('#logout').click();
    await vi.waitFor(() => expect($('.badge__title')?.textContent).toBe('Entrar'));
  });

  it('esqueci a senha → link → nova senha → entra', async () => {
    await go('#esqueci');
    await vi.waitFor(() => expect($('.badge__title').textContent).toBe('Esqueci minha senha'));
    type('#f-email', 'ana.souza@gmail.com');
    submit();
    await vi.waitFor(() => expect($('.mail-sent')?.textContent).toContain('vale por 30 minutos'));
    const { link } = await lastMail('ana.souza@gmail.com');
    await go(link);
    await vi.waitFor(() => expect($('.badge__title')?.textContent).toBe('Criar nova senha'));
    expect(location.hash).toBe('#redefinir');
    type('#f-password', 'Mar-de-morros-verdes');
    submit();
    await vi.waitFor(() => expect($('#toast').textContent).toBe('Senha nova salva. Os outros aparelhos saíram da conta.'));
    // Usar o mesmo link de novo explica o problema
    await go(link);
    await vi.waitFor(() => expect($('.badge__lead')?.textContent).toBe('Este link já foi usado ou foi substituído por um mais novo.'));
  });

  it('administrador vê o painel, filtra e desativa', async () => {
    $('#logout').click();
    await vi.waitFor(() => expect($('#nav').hidden).toBe(true));
    await go('#criar');
    await vi.waitFor(() => expect($('#f-name')).not.toBeNull());
    type('#f-name', 'Admin');
    type('#f-email', 'admin@cracha.test');
    type('#f-password', 'Lanterna-de-papel-9');
    $('#f-acceptTerms').checked = true;
    submit();
    await vi.waitFor(() => expect($('.badge__title').textContent).toBe('Confira seu e-mail'));
    await go((await lastMail('admin@cracha.test')).link);
    await vi.waitFor(() => expect($('#f-password')).not.toBeNull());
    type('#f-password', 'Lanterna-de-papel-9');
    submit();
    await vi.waitFor(() => expect($('#nav-admin').hidden).toBe(false));
    expect($('.badge__strip').textContent).toBe('Administrador');
    await go('#admin');
    await vi.waitFor(() => expect($$('table.users tbody tr')).toHaveLength(2));
    expect($$('.tabs button').map((b) => b.textContent)).toEqual(['Todos2', 'Aguardando e-mail0', 'Ativos2', 'Desativados0']);
    const ana = $$('table.users tbody tr').find((tr) => tr.textContent.includes('ana.souza@gmail.com'));
    $$('button', ana).find((b) => b.textContent === 'Desativar').click();
    await vi.waitFor(() => expect($('#toast').textContent).toBe('Ana Clara Souza foi desativado e desconectado.'));
    await vi.waitFor(() => expect($$('.tabs button')[3].textContent).toBe('Desativados1'));
    $$('.tabs button')[3].click();
    await vi.waitFor(() => expect($$('table.users tbody tr')).toHaveLength(1));
  });
});

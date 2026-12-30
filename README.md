![Crachá — cadastro de usuários com o ciclo de vida completo da conta](.github/banner.png)

# Crachá — cadastro de usuários com o ciclo de vida completo da conta

[![Testes](https://github.com/CodeWhispering/user-registration/actions/workflows/testes.yml/badge.svg)](https://github.com/CodeWhispering/user-registration/actions/workflows/testes.yml)

Cadastro de usuários em Node.js com SQLite embutido. Cobre o ciclo inteiro da conta:
- confirmação de e-mail por link e "esqueci minha senha";
- troca de e-mail com confirmação no endereço novo e troca de senha;
- aparelhos conectados, atividade recente e exclusão da conta;
- painel de administração.

Os e-mails saem por **SMTP de verdade**, com um cliente próprio sem dependências. Em desenvolvimento, ficam numa caixa de saída que a própria página mostra.

É a evolução do [login-validation](https://github.com/CodeWhispering/login-validation) (#12): as regras de senha e o hash scrypt vêm de lá, e as sessões saíram da memória para o banco.

![Crachá — cadastro com as regras de senha](screenshots/register.png)

## O problema

Uma tela de cadastro é fácil. O difícil é tudo o que vem depois, e é onde costumam aparecer as falhas:
- confirmar que o e-mail é da pessoa;
- recuperar a senha sem permitir que alguém tome a conta;
- não revelar quem tem cadastro;
- encerrar as sessões quando a senha muda;
- trocar o e-mail sem perder o acesso.

O Crachá resolve esses fluxos de ponta a ponta, com testes para cada caso de segurança.

## Funcionalidades

**Conta**
- **Cadastro** com nome, e-mail e senha. A conta fica "aguardando e-mail" até a confirmação.
- **Confirmação por link**, válido por 24 h e de uso único. A página do link pede a senha criada no cadastro (veja o porquê em *Segurança*) e já entra na conta.
- **Esqueci minha senha:** link válido por 30 min. Ao criar a senha nova, todos os aparelhos saem da conta. Um erro de digitação na senha nova não gasta o link.
- **Troca de senha**, conferindo a atual; os outros aparelhos são desconectados.
- **Troca de e-mail:** confirmação no endereço novo e aviso no antigo. Até confirmar, o e-mail antigo continua valendo, e o pedido pode ser cancelado.
- **Aparelhos conectados** ("Chrome no Windows", IP, último uso): desconectar um ou todos os outros.
- **Atividade recente:** entradas, trocas de senha e de e-mail, aparelhos desconectados.
- **Exclusão da conta** com a senha e a palavra EXCLUIR, e um e-mail de despedida.

**Administração**
- Quem confirmar o e-mail definido em `ADMIN_EMAIL` vira administrador.
- Lista com busca e filtro por situação (aguardando e-mail, ativos, desativados).
- Desativar (encerra todas as sessões na hora), reativar, tornar ou tirar administrador, reenviar a confirmação.
- Proteções: ninguém altera a própria conta pelo painel, e o último administrador não consegue se excluir.

**E-mail**
- `MAIL_MODE=outbox` (padrão): nada é enviado. As mensagens ficam numa **caixa de saída** que a página mostra, com os links clicáveis, e dá para testar todos os fluxos sem servidor de e-mail.
- `MAIL_MODE=smtp`: envia por qualquer SMTP (Gmail com senha de app, Brevo, Amazon SES, o SMTP da sua hospedagem…).
  - Conexão: STARTTLS (587) ou TLS direto (465), com AUTH PLAIN ou LOGIN.
  - Mensagem: texto + HTML em UTF-8.
  - O cliente recusa mandar a senha por conexão sem criptografia.
  - No banco fica só o registro do envio (destinatário, assunto, situação, erro), **sem o corpo**: o link com o token não fica guardado.
- `MAIL_MODE=console`: como `outbox`, e também imprime cada e-mail no terminal do servidor.

## Segurança

| Ameaça | Como o Crachá trata |
|---|---|
| Vazamento do banco | Senhas com **scrypt** e salt próprio. Tokens de link e de sessão (256 bits) guardados só como **SHA-256**: o banco vazado não entrega links nem sessões válidos |
| Descobrir quem tem conta | Cadastro, reenvio e "esqueci a senha" respondem **igual** exista ou não a conta, e a senha passa sempre pelo scrypt. O e-mail sai em segundo plano, então o tempo de resposta também não denuncia. Quem já tem conta recebe um aviso, no máximo um a cada 15 min |
| **Sequestro de conta pré-cadastrada** | Alguém cadastra o *seu* e-mail com a senha *dele* e espera você clicar no link. Aqui o link **só ativa a conta com a senha criada no cadastro**, e um novo cadastro numa conta pendente substitui a senha. Quem ativa precisa ter o e-mail *e* saber a senha; se ela não conferir, "Esqueci a senha" resolve, porque também prova a posse do e-mail |
| Força bruta | 5 senhas erradas (por IP + e-mail) bloqueiam por 15 min, com `Retry-After`. A senha atual (troca de senha ou e-mail, exclusão) e a senha do link de confirmação têm o mesmo limite |
| Spam pelos formulários | Limite por IP nas rotas que disparam e-mail (10 a cada 10 min) e no máximo um reenvio por minuto para cada conta |
| Sessão roubada | Cookie `HttpOnly`, `SameSite=Strict` e `Secure` com HTTPS. Expira após 7 dias sem uso ou 30 dias no total. Trocar ou redefinir a senha encerra as outras sessões, e desativar a conta encerra todas |
| CSRF | `SameSite=Strict` e corpos só em `application/json`, que um formulário de outro site não envia |
| Link exposto | O token vai no fragmento da URL (`#verificar=...`), que o navegador não manda ao servidor nem em `Referer`. A página lê o token e o **tira da barra de endereço** na hora |
| Injeção em cabeçalho de e-mail | E-mails validados num formato sem `<`, `>`, vírgula, aspas ou quebra de linha. O cliente SMTP confere de novo antes de enviar |

As regras de senha seguem a NIST SP 800-63B (as mesmas do login-validation):
- mínimo de 10 caracteres;
- sem regras arbitrárias de composição;
- bloqueio de senhas comuns e de senhas que contêm o e-mail.

## Endpoints

| Método | Rota | Descrição |
|---|---|---|
| `POST` | `/api/register` | Cria a conta (`name`, `email`, `password`, `acceptTerms`) |
| `POST` | `/api/verify/resend` | Reenvia o link de confirmação |
| `POST` | `/api/links/inspect` | Diz se um link vale e a quem pertence (e-mail mascarado) |
| `POST` | `/api/verify` | Confirma o e-mail (`token`, `password`) e entra |
| `POST` | `/api/login` · `/api/logout` | Entra · sai |
| `POST` | `/api/password/forgot` · `/api/password/reset` | Pede o link · cria a senha nova e entra |
| `POST` | `/api/email/confirm` | Confirma a troca de e-mail |
| `GET` / `PATCH` | `/api/me` | Dados da conta · altera o nome |
| `POST` | `/api/me/password` | Troca a senha |
| `POST` / `DELETE` | `/api/me/email` | Pede / cancela a troca de e-mail |
| `POST` | `/api/me/delete` | Exclui a conta (`password`, `confirm: "EXCLUIR"`) |
| `GET` | `/api/me/sessions` · `/api/me/activity` | Aparelhos · atividade |
| `DELETE` | `/api/me/sessions/:id` | Desconecta um aparelho |
| `POST` | `/api/me/sessions/revoke-others` | Desconecta todos os outros |
| `GET` | `/api/admin/users` | Lista (`q`, `status`, `page`, `pageSize`) |
| `PATCH` | `/api/admin/users/:id` | Muda `status` (active/disabled) e `role` |
| `POST` | `/api/admin/users/:id/resend` | Reenvia a confirmação |
| `GET` / `DELETE` | `/api/dev/outbox` | Caixa de saída (só fora do modo SMTP) |
| `GET` | `/api/health` · `/api/openapi.json` | Situação · especificação OpenAPI 3.1 |

Erros seguem o formato `{ "error": { "code", "message", "details" } }`. Em 422, `details` traz a mensagem de cada campo; em senha errada, `details.remaining` diz quantas tentativas restam.

```bash
curl -X POST http://localhost:3010/api/register \
  -H "Content-Type: application/json" \
  -d '{"name":"Ana Souza","email":"ana@exemplo.com.br","password":"Cerejeira-azul-no-quintal","acceptTerms":true}'
# 202 {"status":"pending","email":"ana@exemplo.com.br"}
```

## Tecnologias

- **Node.js 22** sem dependências de produção: `node:http`, `node:sqlite`, `node:crypto` (scrypt, tokens) e `node:net`/`node:tls` (cliente SMTP)
- **SQLite** com migrações, chaves estrangeiras e transações
- **Vite** e JavaScript puro (ES Modules) na página; as regras de validação são as mesmas no navegador e no servidor
- Fontes Archivo e Azeret Mono via Fontsource
- **Vitest** e **jsdom** nos testes

## Configuração

Copie `.env.example` para `.env`. Nada é obrigatório para testar: sem configuração, os e-mails ficam na caixa de saída da página.

| Variável | Padrão | Uso |
|---|---|---|
| `PORT` / `HOST` | `3010` / `127.0.0.1` | Onde o servidor escuta |
| `BASE_URL` | `http://localhost:5173` no `dev`, `http://localhost:3010` no `start` | Endereço da página nos links dos e-mails. Em produção, o seu domínio com `https://` |
| `DATABASE_FILE` | `data/accounts.db` | Banco (criado automaticamente) |
| `ADMIN_EMAIL` | vazio | Quem confirmar este e-mail vira administrador |
| `MAIL_MODE` | `outbox` | `outbox`, `console` ou `smtp` |
| `MAIL_FROM` / `MAIL_FROM_NAME` | — / `Crachá` | Remetente (obrigatório com SMTP, de um domínio que o seu SMTP aceite) |
| `SMTP_HOST` / `SMTP_PORT` | — / `587` | Servidor SMTP |
| `SMTP_SECURE` | `false` | `true` para TLS direto (porta 465) |
| `SMTP_USER` / `SMTP_PASS` | vazios | Login no SMTP. Coloque só no `.env`, que não vai para o Git |
| `SECURE_COOKIES` | ligado se `BASE_URL` for https | Cookie só por HTTPS |
| `TIME_ZONE` | `America/Sao_Paulo` | Datas dos e-mails |
| `RATE_LIMIT` · `TRUST_PROXY` · `CORS_ORIGINS` | `120` · `false` · vazio | Limite geral por minuto, proxy reverso e origens liberadas |

## Instalação e execução

> **No Windows:** dois cliques em `iniciar.bat` instalam as dependências (só na primeira vez) e abrem o projeto.

Requisitos: **Node.js 22.13 ou mais novo** (por causa do `node:sqlite`) e npm. Funciona no Windows, Linux e macOS.

```bash
git clone https://github.com/CodeWhispering/user-registration.git
cd user-registration
npm install
npm run dev      # API (3010) + página (5173) — abra http://localhost:5173
```

Crie uma conta, clique em **Caixa de saída** no canto da tela, abra o e-mail e clique no link.

Produção:

```bash
npm run build
npm start        # API e página em http://localhost:3010
```

## Estrutura

```
user-registration/
├── server/
│   ├── index.js         # .env, banco, e-mail e servidor
│   ├── app.js           # Rotas, cookie de sessão, guardas de login e de administrador
│   ├── accounts.js      # Ciclo de vida da conta em SQLite: usuários, links, sessões, atividade, caixa de saída
│   ├── mail.js          # Modelos dos e-mails e envio em segundo plano (outbox, console, smtp)
│   ├── smtp.js          # Cliente SMTP: STARTTLS/TLS, AUTH, MIME
│   ├── security.js      # scrypt, tokens, bloqueio por tentativas, cookies (do login-validation)
│   ├── shared/          # Regras de validação usadas pelo servidor e pela página
│   ├── db.js · http.js · openapi.js
├── src/                 # Página (main.js, cliente da API, formatação)
└── tests/               # Vitest; servidor SMTP falso e certificado só para testes
```

## Testes

```bash
npm test
```

62 testes:

- **Cliente SMTP** contra um servidor SMTP falso que fala o protocolo de verdade:
  - STARTTLS + AUTH PLAIN e TLS direto + AUTH LOGIN;
  - recusa de certificado não confiável e de senha sem criptografia;
  - senha errada, destinatário recusado e servidor fora do ar;
  - cabeçalhos com acento e proteção contra injeção de cabeçalho.
- **API real** com SQLite em memória e relógio controlado:
  - cadastro, confirmação com senha e links de uso único;
  - **sequestro de conta pré-cadastrada** e respostas iguais para contas inexistentes;
  - reenvio limitado, expiração dos links (24 h e 30 min) e bloqueio após 5 tentativas;
  - sessões (listar, desconectar, expirar após 7 dias sem uso);
  - esqueci a senha, troca de senha e de e-mail (inclusive para um e-mail de outra conta);
  - exclusão, administração e o último administrador;
  - envio por SMTP sem guardar o corpo, falha de envio registrada e limite de e-mails por IP.
- **Validação**, herdada do login-validation, mais os casos do e-mail mais rígido.
- **Página em jsdom** contra a API real (num processo separado):
  - cadastro com as regras ao vivo e sugestão de e-mail;
  - link pela caixa de saída (o token sai da URL), senha errada e certa;
  - conta (nome, aparelhos, atividade, troca de senha e de e-mail);
  - esqueci a senha e link reutilizado;
  - painel de administração.
- **Infraestrutura HTTP** compartilhada.

O certificado em `tests/fixtures/smtp-test-only.*` é autoassinado, vale só para `localhost` e existe apenas para testar o TLS do cliente SMTP. Não use em nenhum servidor.

## Capturas de tela

As pessoas e os e-mails das capturas são fictícios.

| Caixa de saída com o link | Minha conta |
|---|---|
| ![Caixa de saída](screenshots/outbox.png) | ![Conta](screenshots/desktop.png) |

| Administração | Celular |
|---|---|
| ![Administração](screenshots/admin.png) | ![Conta no celular](screenshots/mobile-account.png) |

## Licença

MIT — veja [LICENSE](LICENSE).

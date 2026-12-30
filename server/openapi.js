/** Descrição OpenAPI 3.1 (servida em /api/openapi.json). */
const json = (schema) => ({ 'application/json': { schema } });
const ref = (name) => ({ $ref: `#/components/schemas/${name}` });
const error = (description) => ({ description, content: json(ref('Error')) });
const body = (properties, required = Object.keys(properties)) => ({ required: true, content: json({ type: 'object', additionalProperties: false, properties, required }) });
const str = (extra = {}) => ({ type: 'string', ...extra });
const session = { security: [{ cookie: [] }] };
const userResponse = { description: 'OK; inicia a sessão (cookie cracha_sessao)', content: json({ type: 'object', properties: { user: ref('User') } }) };

export const openApiSpec = {
  openapi: '3.1.0',
  info: {
    title: 'Crachá — API de cadastro de usuários',
    version: '1.0.0',
    description:
      'Ciclo de vida da conta: cadastro com confirmação de e-mail, login, esqueci a senha, troca de e-mail e senha, sessões, atividade, exclusão e administração. Respostas de cadastro, reenvio e "esqueci a senha" são iguais exista ou não a conta.',
    license: { name: 'MIT' },
  },
  servers: [{ url: '/' }],
  components: {
    securitySchemes: { cookie: { type: 'apiKey', in: 'cookie', name: 'cracha_sessao' } },
    schemas: {
      User: {
        type: 'object',
        properties: {
          id: { type: 'integer' },
          name: str(),
          email: str({ format: 'email' }),
          status: str({ enum: ['pending', 'active', 'disabled'] }),
          role: str({ enum: ['user', 'admin'] }),
          emailVerifiedAt: { type: ['string', 'null'], format: 'date-time' },
          pendingEmail: { type: ['string', 'null'] },
          createdAt: str({ format: 'date-time' }),
          passwordChangedAt: { type: ['string', 'null'], format: 'date-time' },
          lastLoginAt: { type: ['string', 'null'], format: 'date-time' },
        },
      },
      Error: {
        type: 'object',
        properties: { error: { type: 'object', properties: { code: str(), message: str(), details: { type: ['object', 'null'], description: 'Em 422, a mensagem de cada campo; em falhas de senha, "remaining" (tentativas restantes)' } } } },
      },
    },
  },
  paths: {
    '/api/health': { get: { summary: 'Situação do serviço e modo de e-mail', responses: { 200: { description: 'OK' } } } },
    '/api/register': {
      post: {
        summary: 'Cria a conta e envia o link de confirmação',
        requestBody: body({ name: str({ maxLength: 80 }), email: str({ format: 'email' }), password: str({ minLength: 10, maxLength: 128 }), acceptTerms: { type: 'boolean', const: true } }),
        responses: { 202: { description: 'Sempre a mesma resposta, exista ou não a conta' }, 422: error('Campos inválidos'), 429: error('Muitos pedidos') },
      },
    },
    '/api/verify/resend': { post: { summary: 'Reenvia o link de confirmação (no máximo 1 por minuto)', requestBody: body({ email: str() }), responses: { 202: { description: 'Sempre a mesma resposta' } } } },
    '/api/links/inspect': {
      post: {
        summary: 'Diz se um link ainda vale e a quem pertence (e-mail mascarado)',
        requestBody: body({ token: str(), purpose: str({ enum: ['verify', 'reset', 'email_change'] }) }),
        responses: { 200: { description: '{ valid, reason?, email?, expiresAt? }' } },
      },
    },
    '/api/verify': {
      post: {
        summary: 'Confirma o e-mail (exige a senha criada no cadastro) e inicia a sessão',
        requestBody: body({ token: str(), password: str() }),
        responses: { 200: userResponse, 400: error('Link inválido'), 403: error('Senha incorreta ou conta desativada'), 410: error('Link usado ou expirado') },
      },
    },
    '/api/login': {
      post: {
        summary: 'Entra na conta',
        requestBody: body({ email: str(), password: str() }),
        responses: { 200: userResponse, 401: error('E-mail ou senha incorretos (details.remaining)'), 403: error('E-mail não confirmado ou conta desativada'), 429: error('Bloqueado por tentativas erradas (Retry-After)') },
      },
    },
    '/api/logout': { post: { summary: 'Sai (apaga a sessão e o cookie)', responses: { 204: { description: 'OK' } } } },
    '/api/password/forgot': { post: { summary: 'Envia o link para criar nova senha (vale 30 min)', requestBody: body({ email: str() }), responses: { 202: { description: 'Sempre a mesma resposta' } } } },
    '/api/password/reset': {
      post: {
        summary: 'Cria a nova senha pelo link, encerra todas as sessões e entra',
        requestBody: body({ token: str(), password: str() }),
        responses: { 200: userResponse, 400: error('Link inválido'), 410: error('Link usado ou expirado'), 422: error('Senha fraca') },
      },
    },
    '/api/email/confirm': { post: { summary: 'Confirma a troca de e-mail pelo link enviado ao endereço novo', requestBody: body({ token: str() }), responses: { 200: userResponse, 409: error('Endereço passou a ser de outra conta'), 410: error('Link usado ou expirado') } } },
    '/api/me': {
      get: { ...session, summary: 'Dados da conta', responses: { 200: userResponse, 401: error('Sem sessão') } },
      patch: { ...session, summary: 'Altera o nome', requestBody: body({ name: str({ maxLength: 80 }) }), responses: { 200: userResponse, 422: error('Nome inválido') } },
    },
    '/api/me/password': {
      post: {
        ...session,
        summary: 'Troca a senha (encerra as outras sessões)',
        requestBody: body({ currentPassword: str(), newPassword: str() }),
        responses: { 200: { description: '{ otherSessionsClosed }' }, 403: error('Senha atual incorreta'), 422: error('Senha nova fraca') },
      },
    },
    '/api/me/email': {
      post: { ...session, summary: 'Pede a troca de e-mail (confirmação no endereço novo, aviso no antigo)', requestBody: body({ newEmail: str(), password: str() }), responses: { 202: { description: '{ pendingEmail }' }, 403: error('Senha incorreta') } },
      delete: { ...session, summary: 'Cancela a troca de e-mail pendente', responses: { 200: userResponse } },
    },
    '/api/me/delete': {
      post: { ...session, summary: 'Exclui a conta e os dados', requestBody: body({ password: str(), confirm: str({ const: 'EXCLUIR' }) }), responses: { 204: { description: 'Excluída' }, 403: error('Senha incorreta'), 409: error('Único administrador') } },
    },
    '/api/me/sessions': { get: { ...session, summary: 'Aparelhos conectados', responses: { 200: { description: 'OK' } } } },
    '/api/me/sessions/{id}': { delete: { ...session, summary: 'Encerra uma sessão de outro aparelho', parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }], responses: { 204: { description: 'Encerrada' }, 404: error('Não encontrada') } } },
    '/api/me/sessions/revoke-others': { post: { ...session, summary: 'Encerra todas as outras sessões', responses: { 200: { description: '{ closed }' } } } },
    '/api/me/activity': { get: { ...session, summary: 'Últimas 20 atividades da conta', responses: { 200: { description: 'OK' } } } },
    '/api/admin/users': {
      get: {
        ...session,
        summary: 'Lista usuários (administrador)',
        parameters: [
          { name: 'q', in: 'query', schema: str({ maxLength: 100 }) },
          { name: 'status', in: 'query', schema: str({ enum: ['pending', 'active', 'disabled'] }) },
          { name: 'page', in: 'query', schema: { type: 'integer', minimum: 1 } },
          { name: 'pageSize', in: 'query', schema: { type: 'integer', minimum: 1, maximum: 100 } },
        ],
        responses: { 200: { description: 'OK' }, 403: error('Não é administrador') },
      },
    },
    '/api/admin/users/{id}': {
      patch: {
        ...session,
        summary: 'Ativa/desativa ou muda o papel (desativar encerra as sessões)',
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        requestBody: body({ status: str({ enum: ['active', 'disabled'] }), role: str({ enum: ['user', 'admin'] }) }, []),
        responses: { 200: userResponse, 409: error('Própria conta ou e-mail não confirmado') },
      },
    },
    '/api/admin/users/{id}/resend': { post: { ...session, summary: 'Reenvia a confirmação de uma conta pendente', parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }], responses: { 202: { description: 'Enviado' } } } },
    '/api/dev/outbox': {
      get: { summary: 'Caixa de saída (só quando MAIL_MODE não é smtp)', responses: { 200: { description: 'OK' }, 404: error('Desligada com SMTP') } },
      delete: { summary: 'Esvazia a caixa de saída', responses: { 204: { description: 'OK' } } },
    },
  },
};

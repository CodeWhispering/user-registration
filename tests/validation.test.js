// Testes herdados do login-validation (#12), mais os casos do e-mail mais rígido deste projeto.
import { describe, it, expect } from 'vitest';
import {
  validateEmail,
  suggestEmail,
  validateName,
  validatePassword,
  passwordChecks,
  passwordStrength,
  validateRegistration,
  validateLogin,
  normalizeEmail,
} from '../server/shared/validation.js';

describe('e-mail', () => {
  it('valida e normaliza', () => {
    expect(validateEmail('Ana@Exemplo.com')).toBeNull();
    expect(normalizeEmail('  Ana@Exemplo.COM ')).toBe('ana@exemplo.com');
    expect(validateEmail('')).toBe('Informe seu e-mail');
    for (const bad of ['ana', 'ana@', '@x.com', 'ana@x', 'ana @x.com', 'ana@x.c']) expect(validateEmail(bad)).toBe('E-mail inválido');
    expect(validateEmail(`${'a'.repeat(250)}@x.com`)).toBe('E-mail inválido');
  });

  it('sugere domínios digitados errado', () => {
    expect(suggestEmail('luiz@gmial.com')).toBe('luiz@gmail.com');
    expect(suggestEmail('luiz@hotmal.com')).toBe('luiz@hotmail.com');
    expect(suggestEmail('luiz@gmail.com')).toBeNull();
    expect(suggestEmail('sem-arroba')).toBeNull();
  });
});

describe('nome', () => {
  it('valida tamanho e caracteres', () => {
    expect(validateName('Luiz')).toBeNull();
    expect(validateName(' a ')).toBe('Informe seu nome');
    expect(validateName('x'.repeat(81))).toMatch(/máximo 80/);
    expect(validateName('<script>')).toMatch(/< ou >/);
  });
});

describe('senha', () => {
  it('exige comprimento mínimo e máximo', () => {
    expect(validatePassword('')).toBe('Crie uma senha');
    expect(validatePassword('curta123')).toBe('Use pelo menos 10 caracteres');
    expect(validatePassword('x'.repeat(129))).toMatch(/no máximo 128/);
  });

  it('bloqueia senhas comuns e repetidas', () => {
    expect(validatePassword('password123')).toBe('Esta senha é comum demais; escolha outra');
    expect(validatePassword('Senha12345')).toBe('Esta senha é comum demais; escolha outra');
    expect(validatePassword('zzzzzzzzzzzz')).toBe('Esta senha é comum demais; escolha outra');
  });

  it('bloqueia senha que contém o e-mail', () => {
    expect(validatePassword('luizpedro2026!', 'luizpedro@exemplo.com')).toBe('A senha não pode conter seu e-mail');
  });

  it('não impõe regras de composição: frase longa só com letras é aceita', () => {
    expect(validatePassword('cavalo bateria grampo correto')).toBeNull();
  });

  it('checklist em tempo real', () => {
    expect(passwordChecks('', '')).toEqual({ length: false, common: false, email: false });
    expect(passwordChecks('Trilha-Verde-2026', 'ana@x.com')).toEqual({ length: true, common: true, email: true });
  });

  it('força cresce com tamanho e variedade e cai com padrões', () => {
    expect(passwordStrength('').score).toBe(0);
    expect(passwordStrength('abcdefghij').score).toBeLessThan(passwordStrength('Trilha-Verde-2026!').score);
    expect(passwordStrength('Trilha-Verde-2026!').score).toBe(4);
    expect(passwordStrength('password123').score).toBe(1);
    expect(passwordStrength('aaaaaa1234').bits).toBeLessThan(passwordStrength('a8f!k2p0q7').bits);
  });
});

describe('formulários', () => {
  it('cadastro reúne todos os erros, inclusive confirmação', () => {
    expect(validateRegistration({ name: '', email: 'x', password: '123', confirm: '1234' })).toEqual({
      name: 'Informe seu nome',
      email: 'E-mail inválido',
      password: 'Use pelo menos 10 caracteres',
      confirm: 'As senhas não coincidem',
    });
    expect(validateRegistration({ name: 'Ana', email: 'ana@x.com', password: 'Trilha-Verde-2026', confirm: 'Trilha-Verde-2026' })).toEqual({});
  });

  it('login exige e-mail válido e senha', () => {
    expect(validateLogin({ email: '', password: '' })).toEqual({ email: 'Informe seu e-mail', password: 'Informe sua senha' });
    expect(validateLogin({ email: 'ana@x.com', password: 'qualquer' })).toEqual({});
  });
});

describe('e-mail seguro para cabeçalhos', () => {
  it('recusa caracteres que quebrariam um cabeçalho de e-mail', () => {
    for (const bad of ['a<b>@x.com', 'a,b@x.com', 'a"b@x.com', 'ana@x', 'a..b@x.com', `${'a'.repeat(65)}@x.com`, 'ana@-x.com']) {
      expect(validateEmail(bad), bad).toBe('E-mail inválido');
    }
    for (const ok of ['Ana.Souza+trabalho@Exemplo.com.br', "o'neil@x.io", 'a_b-c@sub.dominio.com']) expect(validateEmail(ok), ok).toBeNull();
  });
});

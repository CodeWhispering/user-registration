/**
 * Banco SQLite embutido do Node (node:sqlite, Node 22.13+), sem dependências.
 * Use ":memory:" nos testes e um arquivo em data/ no uso normal.
 */
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export function openDatabase(file, migrations) {
  if (file !== ':memory:') mkdirSync(dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec('PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 3000;');
  db.exec('CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)');
  const row = db.prepare('SELECT version FROM schema_version').get();
  let version = row ? row.version : 0;
  if (!row) db.prepare('INSERT INTO schema_version (version) VALUES (0)').run();
  for (let i = version; i < migrations.length; i += 1) {
    transaction(db, () => {
      db.exec(migrations[i]);
      db.prepare('UPDATE schema_version SET version = ?').run(i + 1);
    });
    version = i + 1;
  }
  return db;
}

/**
 * Executa `fn` numa transação (desfaz tudo se lançar erro).
 * Chamadas aninhadas usam SAVEPOINT, então uma operação pode reutilizar outra.
 */
const depth = new WeakMap();
export function transaction(db, fn) {
  const level = depth.get(db) ?? 0;
  const name = `sp${level}`;
  db.exec(level === 0 ? 'BEGIN' : `SAVEPOINT ${name}`);
  depth.set(db, level + 1);
  try {
    const result = fn();
    db.exec(level === 0 ? 'COMMIT' : `RELEASE ${name}`);
    return result;
  } catch (error) {
    db.exec(level === 0 ? 'ROLLBACK' : `ROLLBACK TO ${name}; RELEASE ${name}`);
    throw error;
  } finally {
    depth.set(db, level);
  }
}

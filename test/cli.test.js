import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

test('CLI emits valid JSON', () => {
  const r = spawnSync(process.execPath, ['bin/jwt-inspect-lite.js', '--file', 'examples/sample.jwt', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(r.status, 0);
  assert.equal(JSON.parse(r.stdout).header.alg, 'HS256');
});

test('CLI writes claims file', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'jwt-inspect-'));
  const out = path.join(dir, 'claims.json');
  const r = spawnSync(process.execPath, ['bin/jwt-inspect-lite.js', '--file', 'examples/sample.jwt', '--format', 'claims', '-o', out], { encoding: 'utf8' });
  assert.equal(r.status, 0);
  assert.equal(JSON.parse(readFileSync(out, 'utf8')).sub, 'user_123');
});

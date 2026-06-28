import test from 'node:test';
import assert from 'node:assert/strict';
import { decodeJwt, inspectJwt, formatReport } from '../src/index.js';

const b64 = obj => Buffer.from(JSON.stringify(obj)).toString('base64url');
const token = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ sub: '1', iss: 'demo', aud: 'api', iat: 100, exp: 200 })}.sig`;

test('decodes jwt header and payload', () => {
  const d = decodeJwt(token);
  assert.equal(d.header.alg, 'HS256');
  assert.equal(d.payload.sub, '1');
  assert.equal(d.hasSignature, true);
});

test('detects expired tokens', () => {
  const r = inspectJwt(token, { now: 300 });
  assert.ok(r.warnings.some(w => w.code === 'expired'));
});

test('warns on alg none and missing signature', () => {
  const unsigned = `${b64({ alg: 'none' })}.${b64({ sub: '1' })}.`;
  const r = inspectJwt(unsigned, { now: 100 });
  assert.ok(r.warnings.some(w => w.code === 'alg_none'));
  assert.ok(r.warnings.some(w => w.code === 'missing_signature'));
});

test('formats reports', () => {
  const r = inspectJwt(token, { now: 150 });
  assert.match(formatReport(r, 'text'), /JWT Inspect/);
  assert.match(formatReport(r, 'markdown'), /JWT Inspect Report/);
  assert.match(formatReport(r, 'claims'), /"sub"/);
  assert.doesNotThrow(() => JSON.parse(formatReport(r, 'json')));
});

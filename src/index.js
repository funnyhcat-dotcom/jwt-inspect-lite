function b64urlDecode(input) {
  const pad = '='.repeat((4 - (input.length % 4)) % 4);
  return Buffer.from((input + pad).replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
}

export function decodeJwt(token) {
  const clean = String(token || '').trim().replace(/^Bearer\s+/i, '');
  const parts = clean.split('.');
  if (parts.length < 2 || parts.length > 3) throw new Error('Expected a JWT with header.payload.signature');
  const header = JSON.parse(b64urlDecode(parts[0]));
  const payload = JSON.parse(b64urlDecode(parts[1]));
  const signature = parts[2] || '';
  return { token: clean, header, payload, signatureLength: signature.length, hasSignature: Boolean(signature) };
}

export function inspectJwt(token, options = {}) {
  const decoded = decodeJwt(token);
  const now = Number.isFinite(options.now) ? options.now : Math.floor(Date.now() / 1000);
  const warnings = [];
  const info = [];
  const { header, payload } = decoded;

  if (!decoded.hasSignature || decoded.signatureLength === 0) warnings.push(warn('missing_signature', 'Token has no signature segment.'));
  if (String(header.alg || '').toLowerCase() === 'none') warnings.push(warn('alg_none', 'Header uses alg=none. Do not accept unsigned tokens.'));
  if (!header.alg) warnings.push(warn('missing_alg', 'Header has no alg field.'));
  if (!payload.exp) warnings.push(warn('missing_exp', 'Payload has no exp claim.'));
  else if (payload.exp <= now) warnings.push(warn('expired', `Token expired ${formatDelta(now - payload.exp)} ago.`));
  else info.push(note('expires_in', `Token expires in ${formatDelta(payload.exp - now)}.`));
  if (payload.nbf && payload.nbf > now) warnings.push(warn('not_before_future', `Token is not valid for another ${formatDelta(payload.nbf - now)}.`));
  if (payload.iat && payload.iat > now + 60) warnings.push(warn('issued_in_future', 'iat is in the future.'));
  if (!payload.iss) info.push(note('missing_iss', 'No issuer claim.'));
  if (!payload.aud) info.push(note('missing_aud', 'No audience claim.'));
  if (typeof payload.exp === 'number' && typeof payload.iat === 'number' && payload.exp - payload.iat > 60 * 60 * 24 * 30) warnings.push(warn('long_lifetime', 'Token lifetime is longer than 30 days.'));

  return { ...decoded, now, warnings, info, summary: { warnings: warnings.length, info: info.length } };
}

function warn(code, message) { return { level: 'warning', code, message }; }
function note(code, message) { return { level: 'info', code, message }; }
function formatDelta(seconds) {
  seconds = Math.max(0, Math.floor(seconds));
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (days) return `${days}d ${hours}h`;
  if (hours) return `${hours}h ${minutes}m`;
  if (minutes) return `${minutes}m`;
  return `${seconds}s`;
}

function safe(obj) {
  return JSON.stringify(obj, null, 2);
}

export function formatReport(report, format = 'text') {
  if (format === 'json') return `${JSON.stringify(report, null, 2)}\n`;
  if (format === 'claims') return `${safe(report.payload)}\n`;
  if (format === 'markdown') {
    const lines = ['# JWT Inspect Report', '', `Algorithm: \`${report.header.alg || 'unknown'}\``, `Warnings: ${report.summary.warnings}`, '', '## Header', '', '```json', safe(report.header), '```', '', '## Payload', '', '```json', safe(report.payload), '```'];
    if (report.warnings.length) lines.push('', '## Warnings', '', ...report.warnings.map(w => `- **${w.code}**: ${w.message}`));
    if (report.info.length) lines.push('', '## Info', '', ...report.info.map(i => `- **${i.code}**: ${i.message}`));
    return `${lines.join('\n')}\n`;
  }
  const lines = [`JWT Inspect: ${report.summary.warnings} warnings, ${report.summary.info} info`, `Algorithm: ${report.header.alg || 'unknown'} · type: ${report.header.typ || 'unknown'} · signed: ${report.hasSignature ? 'yes' : 'no'}`, '', 'Header:', safe(report.header), '', 'Payload:', safe(report.payload)];
  if (report.warnings.length) lines.push('', 'Warnings:', ...report.warnings.map(w => `~ ${w.code} — ${w.message}`));
  if (report.info.length) lines.push('', 'Info:', ...report.info.map(i => `i ${i.code} — ${i.message}`));
  return `${lines.join('\n')}\n`;
}

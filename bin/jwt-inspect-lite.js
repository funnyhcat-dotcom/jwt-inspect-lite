#!/usr/bin/env node
import fs from 'node:fs';
import { inspectJwt, formatReport } from '../src/index.js';

function help() {
  return `jwt-inspect-lite\n\nDecode JWTs locally and inspect claims, expiry, and common safety warnings.\n\nUsage:\n  jwt-inspect-lite [token] [options]\n  jwt-inspect [token] [options]\n\nOptions:\n  --file <file>                    Read token from file\n  --format <text|json|markdown|claims> Output format (default: text)\n  --fail-on-warning                Exit non-zero if warnings are found\n  -o, --output <file>              Write output to file\n  -h, --help                       Show help\n\nExamples:\n  jwt-inspect eyJhbGciOi...\n  jwt-inspect --file token.txt --format markdown\n  pbpaste | jwt-inspect --format claims\n`;
}
const args = process.argv.slice(2);
if (args.includes('-h') || args.includes('--help')) { process.stdout.write(help()); process.exit(0); }
let file = null, output = null, format = 'text', failOnWarning = false;
const parts = [];
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--file') file = args[++i];
  else if (a === '--format') format = args[++i] || format;
  else if (a === '--fail-on-warning') failOnWarning = true;
  else if (a === '-o' || a === '--output') output = args[++i];
  else if (!a.startsWith('-')) parts.push(a);
  else { console.error(`Unknown option: ${a}`); process.exit(2); }
}
if (!['text', 'json', 'markdown', 'claims'].includes(format)) { console.error('Invalid --format'); process.exit(2); }
try {
  const token = file ? fs.readFileSync(file, 'utf8') : parts.length ? parts.join('') : fs.readFileSync(0, 'utf8');
  const report = inspectJwt(token);
  const out = formatReport(report, format);
  if (output) fs.writeFileSync(output, out); else process.stdout.write(out);
  if (failOnWarning && report.summary.warnings) process.exit(1);
} catch (err) {
  console.error(`jwt-inspect-lite: ${err.message}`);
  process.exit(1);
}

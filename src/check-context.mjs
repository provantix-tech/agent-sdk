#!/usr/bin/env node
// Check the saved decision context copies against a Provantix export, on your own machine. Nothing is sent anywhere.
//
//   node check-context.mjs <export directory> <directory of saved copies> [--key-file <file>] [--json]
//
// With the key it also proves that each copy decrypts. Run the Provantix export verifier on the export as well: this checks the records that
// name a copy, not that the export is complete or signed.

import fs from 'node:fs';
import path from 'node:path';
import { checkDecisionContext, FileContextStore } from './context.mjs';

const args = process.argv.slice(2);
const json = args.includes('--json');
const keyAt = args.indexOf('--key-file');
const keyFile = keyAt >= 0 ? args[keyAt + 1] : null;
const [exportDir, storeDir] = args.filter((a, i) => !a.startsWith('--') && (keyAt < 0 || i !== keyAt + 1));

if (!exportDir || !storeDir || (keyAt >= 0 && !keyFile)) {
  console.error('usage: check-context.mjs <export directory> <directory of saved copies> [--key-file <file>] [--json]');
  process.exit(2);
}

try {
  let key = null;
  if (keyFile) {
    const bytes = fs.readFileSync(keyFile);
    key = bytes.length === 32 ? bytes : bytes.toString('utf8');
  }
  const records = fs.readFileSync(path.join(exportDir, 'records.jsonl'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
  const { ok, results } = await checkDecisionContext({ records, store: new FileContextStore(storeDir), key });
  if (json) console.log(JSON.stringify({ ok, results }, null, 2));
  else {
    for (const r of results) console.log(`${r.status.padEnd(14)} record ${r.record_id}  ${r.ref}`);
    console.log(`${results.length} ${results.length === 1 ? 'record names' : 'records name'} a saved copy. ${ok ? 'ok' : 'FAILED'}`);
  }
  process.exit(ok ? 0 : 1);
} catch (e) {
  console.error(`could not check: ${e.message}`);
  process.exit(2);
}

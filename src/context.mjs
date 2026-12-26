// Decision context (PRO-172): keep what the model was shown when it acted, without Provantix ever holding it.
//
// Off unless you turn it on. When it is on, the text is encrypted here with a key only you hold and written to storage you provide.
// The action's sealed record gets a fingerprint (SHA-256) of that encrypted copy and the list of sources: who each part came from, its
// name and its length. The text, and the key, never leave your side. If the copy is changed, the fingerprint no longer matches. If you delete
// the copy, the record and its export still verify.
//
//   const emitter = new AgentEmitter({ ..., decisionContext: { key: newContextKey(), store: new FileContextStore('./context') } });
//   await emitter.emitWithContext(aar, [
//     { from: 'system', text: systemPrompt },
//     { from: 'user', text: question },
//     { from: 'document', name: 'invoice-771.pdf', text: invoiceText },
//     { from: 'model_output', text: modelReply },
//   ]);
//
// What this shows: what your code passed here, unchanged since. It does not show that the model used it, that it was true, or that your
// code passed everything.

import fs from 'node:fs';
import path from 'node:path';
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { verifyRecord } from './vendor/integrity.mjs';

export const CONTEXT_VERSION = 1;
export const CONTEXT_SOURCES = Object.freeze(['system', 'user', 'assistant', 'tool_result', 'document', 'model_output']);
export const CONTEXT_LIMITS = Object.freeze({ parts: 200, chars: 1_000_000, name: 200, reason: 300 });

const ALG = 'AES-256-GCM';
const REF_RE = /^ctx_[0-9a-f]{32}$/;
const CHANGING = new Set(['write', 'create', 'update', 'delete', 'send', 'execute', 'approve', 'escalate', 'grant', 'revoke', 'upload', 'call_tool', 'call_agent']);
const READING = new Set(['read', 'get', 'list', 'search', 'query', 'fetch', 'lookup', 'view']);

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

/** A new 32-byte key. Keep it where you keep other secrets: without it the saved copies cannot be read, and Provantix does not have it. */
export function newContextKey() {
  return randomBytes(32);
}

/** A key given as 32 bytes, 64 hex characters or base64. */
export function parseContextKey(key) {
  let out = null;
  if (key instanceof Uint8Array) out = Buffer.from(key);
  else if (typeof key === 'string') out = /^[0-9a-f]{64}$/i.test(key.trim()) ? Buffer.from(key.trim(), 'hex') : Buffer.from(key.trim(), 'base64');
  if (!out || out.length !== 32) throw new TypeError('the decision context key must be 32 bytes (a Buffer, 64 hex characters or base64)');
  return out;
}

/** Whether the action changes something. Context is kept only for these. A tool or agent call counts unless its operation says it only reads. */
export function changesSomething(aar) {
  const type = aar?.action?.action_type;
  if (!CHANGING.has(type)) return false;
  if (type === 'call_tool' || type === 'call_agent') return !READING.has(String(aar.action.operation ?? '').toLowerCase());
  return true;
}

function cleanParts(parts) {
  if (!Array.isArray(parts)) throw new TypeError('decision context must be a list of parts');
  return parts.map((p, i) => {
    if (!p || !CONTEXT_SOURCES.includes(p.from)) throw new TypeError(`decision context part ${i}: "from" must be one of ${CONTEXT_SOURCES.join(', ')}`);
    if (typeof p.text !== 'string') throw new TypeError(`decision context part ${i}: "text" must be a string`);
    const name = typeof p.name === 'string' && p.name ? p.name.slice(0, CONTEXT_LIMITS.name) : null;
    return { from: p.from, ...(name ? { name } : {}), text: p.text };
  });
}

/**
 * Encrypt the parts. Returns the bytes to store and the description that goes into the sealed record, or `{ reason }` when there is
 * nothing to keep or it is over the limits (never cut short silently).
 */
export function sealContext({ key, parts, ref = `ctx_${randomBytes(16).toString('hex')}`, capturedAt = new Date().toISOString() }) {
  const k = parseContextKey(key);
  const clean = cleanParts(parts);
  if (!clean.length) return { reason: 'empty' };
  if (clean.length > CONTEXT_LIMITS.parts || clean.reduce((n, p) => n + p.text.length, 0) > CONTEXT_LIMITS.chars) return { reason: 'too_large' };
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', k, iv);
  cipher.setAAD(Buffer.from(ref, 'utf8')); // ties the copy to its reference: one copy cannot stand in for another
  const data = Buffer.concat([cipher.update(JSON.stringify({ v: CONTEXT_VERSION, ref, captured_at: capturedAt, parts: clean }), 'utf8'), cipher.final()]);
  const bundle = Buffer.from(JSON.stringify({ v: CONTEXT_VERSION, ref, alg: ALG, iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64') }), 'utf8');
  const meta = {
    v: CONTEXT_VERSION,
    status: 'kept',
    ref,
    sha256: sha256(bundle),
    bytes: bundle.length,
    alg: ALG,
    key_id: `k_${sha256(k).slice(0, 16)}`,
    // names and lengths only. The names leave your side (they are redacted like any other text), so put no content in them.
    parts: clean.map((p) => ({ from: p.from, ...(p.name ? { name: p.name } : {}), chars: p.text.length })),
  };
  return { bundle, meta };
}

/** Decrypt a saved copy. Throws when the key is wrong or the copy was altered. */
export function openContext({ key, bundle, ref }) {
  const k = parseContextKey(key);
  const b = JSON.parse(Buffer.from(bundle).toString('utf8'));
  if (b.alg !== ALG || (ref && b.ref !== ref)) throw new Error('this is not the saved copy for that reference');
  const decipher = createDecipheriv('aes-256-gcm', k, Buffer.from(b.iv, 'base64'));
  decipher.setAAD(Buffer.from(b.ref, 'utf8'));
  decipher.setAuthTag(Buffer.from(b.tag, 'base64'));
  return JSON.parse(Buffer.concat([decipher.update(Buffer.from(b.data, 'base64')), decipher.final()]).toString('utf8'));
}

/**
 * Saved copies as files in a directory you choose. Any object with the same three async methods works instead (object storage, a database).
 */
export class FileContextStore {
  constructor(dir) {
    if (!dir) throw new TypeError('FileContextStore needs a directory');
    this.dir = dir;
  }

  #file(ref) {
    if (!REF_RE.test(ref)) throw new TypeError('not a decision context reference');
    return path.join(this.dir, `${ref}.ctx`);
  }

  async put(ref, bytes) {
    const file = this.#file(ref);
    await fs.promises.mkdir(this.dir, { recursive: true });
    await fs.promises.writeFile(`${file}.tmp`, bytes, { mode: 0o600 });
    await fs.promises.rename(`${file}.tmp`, file);
  }

  async get(ref) {
    try { return await fs.promises.readFile(this.#file(ref)); } catch (e) { if (e.code === 'ENOENT') return null; throw e; }
  }

  async delete(ref) {
    try { await fs.promises.unlink(this.#file(ref)); return true; } catch (e) { if (e.code === 'ENOENT') return false; throw e; }
  }
}

/**
 * Check the saved copies against the records of an export (the lines of records.jsonl). It checks each record that names a copy and the copy
 * itself. It does not check that the export is complete or signed: run the Provantix verifier on the export for that.
 * @returns {Promise<{ ok: boolean, results: { record_id: string, ref: string, status: 'matches'|'changed'|'missing'|'erased'|'unreadable'|'record_invalid', read: boolean }[] }>}
 */
export async function checkDecisionContext({ records, store, key = null }) {
  const extOf = (r) => r?.erasable?.ext?.value ?? null;
  const intact = (r) => { try { return verifyRecord({ fields: r.fields, erasable: r.erasable, integrity: r.integrity }).valid; } catch { return false; } };
  const erased = new Set(records.filter((r) => extOf(r)?.decision_context_erased && intact(r)).map((r) => extOf(r).decision_context_erased.ref));
  const results = [];
  for (const r of records) {
    const meta = extOf(r)?.decision_context;
    if (!meta || meta.status !== 'kept') continue;
    const row = { record_id: r.record_id ?? null, ref: meta.ref, status: 'matches', read: false };
    results.push(row);
    if (!intact(r)) { row.status = 'record_invalid'; continue; }
    const bundle = REF_RE.test(meta.ref) ? await store.get(meta.ref) : null;
    if (!bundle) { row.status = erased.has(meta.ref) ? 'erased' : 'missing'; continue; }
    if (sha256(bundle) !== meta.sha256) { row.status = 'changed'; continue; }
    if (key) {
      try { openContext({ key, bundle, ref: meta.ref }); row.read = true; } catch { row.status = 'unreadable'; }
    }
  }
  return { ok: results.every((x) => x.status === 'matches' || x.status === 'erased'), results };
}

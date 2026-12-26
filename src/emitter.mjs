// AgentEmitter: the agent-side SDK surface.
//
//   const emitter = new AgentEmitter({ emitterId, tenantId, privateKeyPem, spoolDir: '.spool' })
//   emitter.emitOtelSpan(span)            // or emitter.emitAAR(aar)
//   await emitter.flushAndDrain('http://localhost:3000')
//
// Internally it is a collector: AAR records are gated, humans become handles, text is redacted,
// records are sealed with per-field commitments and shipped as ECDSA-signed batches to the
// control plane's /v1/batches endpoint — the same path boundary collectors use, so agent
// telemetry inherits the full integrity model (chains, daily roots, offline verification).

import fs from 'node:fs';
import path from 'node:path';
import { Collector } from './vendor/collector.mjs';
import { Spool } from './vendor/spool.mjs';
import { generateCollectorKeys, signReceiptRequest } from './vendor/batch.mjs';
import { newHandleKey } from './vendor/handles.mjs';
import { createHash } from 'node:crypto';
import { buildAAR, validateAAR } from './aar.mjs';
import { CONTEXT_LIMITS, CONTEXT_VERSION, changesSomething, parseContextKey, sealContext } from './context.mjs';
import { otelGenAiToAAR } from './otel.mjs';
import { sanitizeLocation, locationFromEnv } from './location.mjs';

class MemorySpool {
  constructor() {
    this.seq = 0;
    this.batches = new Map();
  }
  nextSeq() {
    return ++this.seq;
  }
  enqueue(batch) {
    this.batches.set(batch.batch_seq, batch);
  }
  list() {
    return [...this.batches.values()].sort((a, b) => a.batch_seq - b.batch_seq);
  }
  ack(seq) {
    this.batches.delete(seq);
  }
  count() {
    return this.batches.size;
  }
}

// Human handles are HMAC(principal, handleKey). A fresh random key per process means the
// same human maps to a different handle after every restart, breaking attribution continuity
// (round-2 review). When a durable spool directory is configured we persist the key there so
// handles stay stable across restarts, the same place the batch counter is persisted.
function resolveHandleKey({ spoolDir, handleKey }) {
  if (handleKey) return handleKey;
  if (spoolDir) {
    const keyFile = path.join(spoolDir, 'handle-key.bin');
    try {
      return fs.readFileSync(keyFile);
    } catch {
      const generated = newHandleKey();
      // the spool directory may not exist yet on a first run (the spool creates it, but only after this key is resolved)
      fs.mkdirSync(spoolDir, { recursive: true });
      const tmp = keyFile + '.tmp';
      fs.writeFileSync(tmp, generated, { mode: 0o600 });
      fs.renameSync(tmp, keyFile);
      return generated;
    }
  }
  console.warn(
    '[agent-sdk] no handleKey or spoolDir configured: human handles are keyed with a random '
    + 'per-process key, so the same human will map to different handles after a restart. '
    + 'Pass spoolDir (persists the key and the batch counter) or handleKey for production emitters.',
  );
  return newHandleKey();
}

export class AgentEmitter {
  // The signing key, kept to sign a batch receipt request (the collector inside holds the same key for batches).
  #receiptKey;

  // PRO-172: the customer's key and storage for decision context. Null when the option is off, which is the default.
  #context = null;

  /**
   * @param {object} opts
   * @param {string} opts.emitterId       from POST /api/emitters (emi_…)
   * @param {string} opts.tenantId        tenant the emitter was registered for
   * @param {string} opts.privateKeyPem   emitter signing key (shown once at registration; keep secret)
   * @param {string} [opts.spoolDir]      durable spool directory — persists the batch sequence
   *                                      counter and the handle key across restarts (recommended;
   *                                      without it a restart reuses sequence numbers and the
   *                                      control plane rejects the chain as forked)
   * @param {Buffer} [opts.handleKey]     HMAC key for human handles (default: persisted in
   *                                      spoolDir, else generated per process with a warning)
   * @param {number} [opts.maxBatchRecords]
   * @param {number|null} [opts.spoolMaxBytes] the most the on-disk queue may hold while ingest is unreachable (default 2 GiB,
   *                                    then enqueue throws 'spool full'). Pass null for no limit, for a customer-run deployment
   *                                    with no volume restrictions; the disk is then the only limit.
   * @param {boolean} [opts.seal=true]  sign the hash of every record in each batch (the batch seal, SDK 0.2.0 and later).
   *                                    An auditor can then check, with your emitter's public key, that the emitter itself
   *                                    vouched for each record. Unsealed batches are accepted until the notice period set
   *                                    by Provantix ends; after that they are refused. Leave this on.
   * @param {object} [opts.location]    where this emitter runs and what it acts on, as short codes: { runtime: { provider,
   *                                    region, zone, country }, target: { region, country } }. Defaults to the cloud region
   *                                    the process runs in (AWS_REGION, GOOGLE_CLOUD_REGION, FLY_REGION, VERCEL_REGION),
   *                                    when one is set. Nothing finer than a country is kept. Stored as declared.
   */
  // contentMode: what to keep of a tool's arguments and result, and of anything passed as `content` (also what an OpenTelemetry span's tool text becomes): 'excerpt' (the default,
  // a redacted excerpt of up to 2 KB as readable text), 'hash' (the SHA-256 and byte length only, no text) or 'none' (nothing about the payload). Written on the record when it is not
  // the default. See CONTENT_MODES.
  // decisionContext: { key, store } turns on keeping what the model was shown for actions that change something (see context.mjs). Off by default.
  constructor({ emitterId, tenantId, privateKeyPem, spoolDir = null, handleKey = null, maxBatchRecords = 200, spoolMaxBytes = undefined, seal = true, location = undefined, contentMode = 'excerpt', decisionContext = null }) {
    if (!emitterId || !tenantId || !privateKeyPem) throw new TypeError('emitterId, tenantId and privateKeyPem required');
    if (decisionContext) {
      const { key, store } = decisionContext;
      if (!store || ['put', 'get', 'delete'].some((m) => typeof store[m] !== 'function')) throw new TypeError('decisionContext.store needs put, get and delete');
      this.#context = { key: parseContextKey(key), store };
    }
    this.emitterId = emitterId;
    this.tenantId = tenantId;
    this.#receiptKey = privateKeyPem;
    this.connectorInstance = `otel:${emitterId}`;
    this.location = location === undefined ? locationFromEnv() : sanitizeLocation(location);
    if (!spoolDir) {
      console.warn(
        `[agent-sdk] emitter ${emitterId}: running without a durable spoolDir. Batches and the `
        + 'sequence counter live in memory only; a process restart will reuse sequence numbers '
        + 'and the control plane will reject them as a forked chain. Pass spoolDir in production.',
      );
    }
    this.collector = new Collector({
      collectorId: emitterId,
      privateKeyPem,
      handleKey: resolveHandleKey({ spoolDir, handleKey }),
      spool: spoolDir ? new Spool(spoolDir, spoolMaxBytes === undefined ? {} : { maxBytes: spoolMaxBytes }) : new MemorySpool(),
      maxBatchRecords,
      seal,
      contentMode,
    });
    // Agent principals are non-human, so the gate keeps full records; context is a safety net
    // for human on-behalf-of windows if the app supplies them.
    this.collector.setContext({ inventoryPrincipals: [], candidatePrincipals: [], oboHumanIds: [] });
  }

  static generateKeys() {
    return generateCollectorKeys();
  }

  connector() {
    return this.connectorInstance;
  }

  /** Emit one Agent Action Record. Throws on validation errors. */
  emitAAR(aar) {
    const problems = validateAAR(aar);
    if (problems.length) throw new TypeError(`invalid AAR: ${problems.join('; ')}`);
    return this.collector.ingest(aarToSourceEvent(aar, this));
  }

  /**
   * Emit an action together with what the model was shown when it decided on it. With `decisionContext` off, or for an action that only reads,
   * the record is emitted as emitAAR would emit it and nothing is saved. The action is recorded even when saving the copy fails, and the
   * record then says the context was not kept.
   * @param {object} aar
   * @param {{ from: string, name?: string, text: string }[]} parts
   * @returns {Promise<{ decision: object, context: { status: 'kept'|'not_kept'|'off'|'not_a_change', ref?: string, sha256?: string, reason?: string, error?: string } }>}
   */
  async emitWithContext(aar, parts) {
    const problems = validateAAR(aar);
    if (problems.length) throw new TypeError(`invalid AAR: ${problems.join('; ')}`);
    if (!this.#context) return { decision: this.emitAAR(aar), context: { status: 'off' } };
    if (!changesSomething(aar)) return { decision: this.emitAAR(aar), context: { status: 'not_a_change' } };

    const sealed = sealContext({ key: this.#context.key, parts });
    let meta = sealed.meta ?? null;
    let reason = sealed.reason;
    let error;
    if (meta) {
      try { await this.#context.store.put(meta.ref, sealed.bundle); } catch (e) { meta = null; reason = 'store_failed'; error = String(e?.message ?? e); }
    }
    const stamped = { ...aar, ext: { ...(aar.ext ?? {}), decision_context: meta ?? { v: CONTEXT_VERSION, status: 'not_kept', reason } } };
    const context = meta ? { status: 'kept', ref: meta.ref, sha256: meta.sha256 } : { status: 'not_kept', reason, ...(error ? { error } : {}) };
    return { decision: this.emitAAR(stamped), context };
  }

  /**
   * Delete a saved copy and record that it was deleted. The action's record is untouched and still verifies; it keeps the fingerprint.
   * @param {string} ref
   * @param {{ system: string, agent?: object, reason?: string, correlation?: object }} opts
   */
  async eraseContext(ref, { system, agent, reason, correlation } = {}) {
    if (!this.#context) throw new Error('decision context is not turned on for this emitter');
    const bundle = await this.#context.store.get(ref);
    if (!bundle) throw new Error(`there is no saved copy for ${ref}`);
    // built before anything is deleted, so a bad argument does not leave a deletion with no record of it
    const record = buildAAR({
      tenantId: this.tenantId, emitterId: this.emitterId, system, agent, correlation, eventType: 'ContextErasure',
      action: { type: 'unknown', operation: 'context_erased' },
      ext: { decision_context_erased: { v: CONTEXT_VERSION, ref, sha256: createHash('sha256').update(bundle).digest('hex'), ...(reason ? { reason: String(reason).slice(0, CONTEXT_LIMITS.reason) } : {}) } },
    });
    await this.#context.store.delete(ref);
    return this.emitAAR(record);
  }

  /** Emit one OTel span carrying GenAI attributes. Returns the gate decision, or null if the span is not GenAI telemetry. */
  emitOtelSpan(span, opts = {}) {
    const aar = otelGenAiToAAR(span, { tenantId: this.tenantId, emitterId: this.emitterId, ...opts });
    if (!aar) return null;
    return this.collector.ingest(aarToSourceEvent(aar, this));
  }

  /** Seal pending records into a batch (also called automatically at maxBatchRecords). */
  flush() {
    return this.collector.flush();
  }

  get stats() {
    return this.collector.stats;
  }

  explain() {
    return this.collector.explain();
  }

  /**
   * Ask the platform whether a batch this emitter shipped was stored, with this emitter's own key and no admin token. Resolves the batch's bookkeeping: how many records were
   * accepted and rejected, the digest the platform holds (compare it with the batch's own), whether it carried a seal, and any refusal recorded for that sequence. It never returns
   * a record or any content. A 404 means the platform has no stored batch with that sequence; any other failure throws.
   * @param {string} baseUrl
   * @param {number} batchSeq  the `batch_seq` of a shipped batch (each `flushAndDrain` result lists them)
   * @returns {Promise<object|null>} the receipt, or null when no such batch is stored
   */
  async receipt(baseUrl, batchSeq, { fetchImpl = fetch } = {}) {
    if (!Number.isInteger(batchSeq) || batchSeq < 1) throw new TypeError('batchSeq must be a positive integer');
    const headers = signReceiptRequest({ collectorId: this.emitterId, batchSeq }, this.#receiptKey);
    const res = await fetchImpl(`${String(baseUrl).replace(/\/+$/, '')}/v1/batches/${encodeURIComponent(this.emitterId)}/${batchSeq}/receipt`, { headers });
    if (res.status === 404) return null;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`receipt failed: ${res.status}: ${data?.error ?? res.statusText}`);
    return data;
  }

  /** Flush, then ship every spooled batch in order. Throws on transport failure. */
  async flushAndDrain(baseUrl, { fetchImpl = fetch } = {}) {
    this.flush();
    const results = [];
    const result = await this.collector.drain(async (batch) => {
      const res = await fetchImpl(`${baseUrl}/v1/batches`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(batch),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return { ok: false, error: `${res.status}: ${data?.error ?? res.statusText}` };
      results.push(data);
      return { ok: true };
    });
    if (result.error) throw new Error(`drain failed after ${result.sent} batch(es): ${result.error}`);
    return { ...result, results };
  }
}

// AAR (export profile) -> collector source event.
// The collector applies the boundary guarantees (handles, redaction, commitments, signatures).
export function aarToSourceEvent(aar, emitter) {
  return {
    tenant_id: emitter.tenantId,
    observed_at: aar.observed_at,
    connector_instance: emitter.connectorInstance,
    source_event_id: aar.source.event_id,
    source_system: aar.source.system,
    source_event_type: aar.source.event_type ?? null,
    source_vantage: aar.source.vantage ?? 'inside',
    location: sanitizeLocation(aar.location) ?? emitter.location ?? null,
    principal_kind: 'agent',
    principal_id: aar.agent_hint?.principal ?? aar.agent_hint?.vendor_agent_id ?? null,
    record_type: 'OtelGenAiSpan',
    agent_hint: {
      vendor: aar.agent_hint?.vendor ?? null,
      vendor_agent_id: aar.agent_hint?.vendor_agent_id ?? null,
      agent_version: aar.agent_hint?.agent_version ?? null,
      client_id: aar.agent_hint?.client_id ?? null,
      token_actor: aar.agent_hint?.token_actor ?? null,
      user_agent: aar.agent_hint?.user_agent ?? null,
    },
    action: {
      action_type: aar.action.action_type,
      target_system: aar.action.target_system ?? null,
      target_entity_type: aar.action.target_entity_type ?? null,
      target_entity_id: aar.action.target_entity_id ?? null,
      operation: aar.action.operation ?? null,
      tool_name: aar.action.tool_name ?? null,
      field_names: aar.action.field_names ?? [],
      record_count: aar.action.record_count ?? null,
      external_recipient: aar.action.external_recipient ?? null,
      data_classes: aar.action.data_classes ?? [],
    },
    resources_touched: aar.resources_touched ?? [],
    correlation: aar.correlation ?? {},
    model: aar.model ?? null,
    quality: aar.quality ?? null,
    content: aar.content ? { input_text: aar.content.input_text ?? null, output_text: aar.content.output_text ?? null } : undefined,
    on_behalf_of: aar.on_behalf_of ?? [],
    delegation_chain: aar.delegation_chain ?? [],
    authorization: aar.authorization ?? undefined,
    ext: aar.ext ?? null,
  };
}

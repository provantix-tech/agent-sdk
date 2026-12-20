// The collector: runs inside the customer's boundary.
// Takes source events, applies the principal gate, converts humans to handles, redacts text,
// seals records with commitments, and ships signed batches through a durable spool.
// Spec: plan/03-architecture.md section 1.1 and 3; plan/02-data-model.md sections 2, 6.

import { createHash } from 'node:crypto';
import { classify, CLASS } from './gate.mjs';
import { makeHandle } from './handles.mjs';
import { redact, redactDeep, REDACTION_PROFILE_ID, SUMMARY_MAX_CHARS, dataClassesFromCounts } from './redact.mjs';
import { buildBatch } from './batch.mjs';
import { sealRecord } from './aar.mjs';

/**
 * What the collector keeps of a tool's arguments and result, or of anything passed as `content` (PRO-102):
 *   excerpt  a redacted excerpt of up to 2 KB, as readable text in input_summary and output_summary (the default, and the only behaviour before this setting existed)
 *   hash     no text: the SHA-256 and byte length of each in ext.content_hashes, the shape the hosted intake writes. The text is read in memory to count what redaction
 *            would remove, which still drives the data classes, and to hash it; none of it is kept.
 *   none     nothing about the payload: no text, no hash, no counts. Data classes come only from what the emitter declares.
 * The mode is written on the record (fields.redaction.content_mode) whenever it is not the default, so an auditor can see how each record was captured. A record without it was
 * captured as an excerpt.
 */
export const CONTENT_MODES = Object.freeze(['excerpt', 'hash', 'none']);

const REQUIRED = ['tenant_id', 'observed_at', 'connector_instance', 'source_event_id', 'principal_kind', 'record_type'];

export class Collector {
  /**
   * @param {object} opts
   * @param {string} opts.collectorId
   * @param {string} opts.privateKeyPem   collector signing key (never leaves the customer)
   * @param {Buffer} opts.handleKey       customer-held HMAC key for handles
   * @param {import('./spool.mjs').Spool} opts.spool
   * @param {number} [opts.maxBatchRecords=500]
   * @param {() => Date} [opts.clock]
   * @param {'excerpt'|'hash'|'none'} [opts.contentMode='excerpt'] what to keep of tool arguments, tool results and `content` (see CONTENT_MODES)
   * @param {boolean} [opts.seal=true] sign the hash of every record in each batch (the batch seal), so an auditor can check the emitter itself vouched for each record. Turn off only to match an older platform.
   */
  constructor({ collectorId, privateKeyPem, handleKey, spool, maxBatchRecords = 500, clock = () => new Date(), seal = true, contentMode = 'excerpt' }) {
    if (!CONTENT_MODES.includes(contentMode)) throw new TypeError(`contentMode must be one of ${CONTENT_MODES.join(', ')}`);
    this.contentMode = contentMode;
    this.collectorId = collectorId;
    this.privateKeyPem = privateKeyPem;
    this.handleKey = handleKey;
    this.spool = spool;
    this.maxBatchRecords = maxBatchRecords;
    this.clock = clock;
    this.seal = seal;
    this.ctx = { inventoryPrincipals: new Set(), candidatePrincipals: new Set(), oboHumanIds: new Set() };
    this.pending = [];
    this.rollups = new Map();
    this.stats = { full: 0, [CLASS.OBO_WINDOW]: 0, rollup: 0, rejected: 0 };
  }

  /** Inventory context pushed from the control plane (ids are raw, never sent back). */
  setContext({ inventoryPrincipals = [], candidatePrincipals = [], oboHumanIds = [] }) {
    this.ctx = {
      inventoryPrincipals: new Set(inventoryPrincipals),
      candidatePrincipals: new Set(candidatePrincipals),
      oboHumanIds: new Set(oboHumanIds),
    };
  }

  /**
   * Process one source event. Returns the gate decision.
   * @param {object} ev source event (see README for the shape)
   */
  ingest(ev) {
    for (const k of REQUIRED) {
      if (ev[k] === undefined || ev[k] === null || ev[k] === '') {
        this.stats.rejected += 1;
        throw new TypeError(`event missing ${k}`);
      }
    }
    if (!ev.action || !ev.action.action_type) {
      this.stats.rejected += 1;
      throw new TypeError('event missing action.action_type');
    }
    const decision = classify(
      { principalKind: ev.principal_kind, principalId: ev.principal_id ?? '', recordType: ev.record_type },
      this.ctx,
    );
    if (decision.class === CLASS.ROLLUP) {
      this.#rollup(ev);
      this.stats.rollup += 1;
      return decision;
    }
    this.pending.push(this.#buildRecord(ev, decision));
    this.stats[decision.class] += 1;
    if (this.pending.length >= this.maxBatchRecords) this.flush();
    return decision;
  }

  #principalValue(ev) {
    if (!ev.principal_id) return null;
    return ev.principal_kind === 'human' ? makeHandle(this.handleKey, ev.principal_id) : ev.principal_id;
  }

  #humanHandle(actor) {
    return actor.kind === 'human' ? makeHandle(this.handleKey, actor.id) : actor.id;
  }

  #buildRecord(ev, decision) {
    const hint = ev.agent_hint ?? {};
    const principal = this.#principalValue(ev);
    // P3: stored content is a redacted, truncated excerpt (2 KB), never the full payload.
    const mode = this.contentMode;
    const rawIn = ev.content?.input_text ?? null;
    const rawOut = ev.content?.output_text ?? null;
    const contentHashes = {};
    let contentIn; let contentOut;
    if (mode === 'excerpt') {
      contentIn = redact(rawIn, { maxLength: SUMMARY_MAX_CHARS });
      contentOut = redact(rawOut, { maxLength: SUMMARY_MAX_CHARS });
    } else if (mode === 'hash') {
      // the text is read here only to count what redaction removes and to hash it: the text itself is not kept
      const a = redact(rawIn); const b = redact(rawOut);
      contentIn = { text: null, counts: a.counts, truncated: false };
      contentOut = { text: null, counts: b.counts, truncated: false };
      for (const [key, raw] of [['input_text', rawIn], ['output_text', rawOut]]) {
        if (typeof raw === 'string' && raw.length > 0) contentHashes[key] = { sha256: createHash('sha256').update(raw, 'utf8').digest('hex'), bytes: Buffer.byteLength(raw, 'utf8') };
      }
    } else {
      contentIn = { text: null, counts: {}, truncated: false };
      contentOut = { text: null, counts: {}, truncated: false };
    }
    const ext = redactDeep(ev.ext ?? null);
    const extValue = Object.keys(contentHashes).length ? { ...(ext.value ?? {}), content_hashes: contentHashes } : ext.value;
    // P3: data classes are derived from redaction hits and merged with emitter-declared
    // classes; the derivation is deterministic (redact.mjs RULE_TO_DATA_CLASS).
    const derivedClasses = dataClassesFromCounts(mergeCounts(contentIn.counts, contentOut.counts, ext.counts));
    const dataClasses = [...new Set([...(ev.action.data_classes ?? []), ...derivedClasses])].sort();
    const contentTruncated = contentIn.truncated || contentOut.truncated;

    const fields = {
      tenant_id: ev.tenant_id,
      observed_at: ev.observed_at,
      gate_class: decision.class,
      source: {
        connector_instance: ev.connector_instance,
        system: ev.source_system ?? null,
        event_id: ev.source_event_id,
        event_type: ev.source_event_type ?? null,
        vantage: ev.source_vantage ?? 'destination',
      },
      principal: { kind: ev.principal_kind, id: principal },
      agent_hint: {
        vendor: hint.vendor ?? null,
        vendor_agent_id: hint.vendor_agent_id ?? null,
        agent_version: hint.agent_version ?? null,
        client_id: hint.client_id ?? null,
        token_actor: hint.token_actor ?? null,
      },
      action: {
        action_type: ev.action.action_type,
        target_system: ev.action.target_system ?? null,
        target_entity_type: ev.action.target_entity_type ?? null,
        target_entity_id: ev.action.target_entity_id ?? null,
        operation: ev.action.operation ?? null,
        tool_name: ev.action.tool_name ?? null,
        field_names: ev.action.field_names ?? [],
        record_count: ev.action.record_count ?? null,
        external_recipient: ev.action.external_recipient ?? null,
        data_classes: dataClasses,
      },
      resources_touched: (ev.resources_touched ?? []).map((r) => ({
        system: r.system,
        entity_type: r.entity_type ?? null,
        entity_id: r.entity_id,
        action_type: r.action_type ?? null,
      })),
      correlation: {
        trace_id: ev.correlation?.trace_id ?? null,
        span_id: ev.correlation?.span_id ?? null,
        parent_span_id: ev.correlation?.parent_span_id ?? null,
        session_id: ev.correlation?.session_id ?? null,
        conversation_id: ev.correlation?.conversation_id ?? null,
      },
      ...(ev.location ? { location: ev.location } : {}),
      model: ev.model ?? null,
      quality: ev.quality ?? null,
      redaction: {
        profile: REDACTION_PROFILE_ID,
        counts: mergeCounts(contentIn.counts, contentOut.counts, ext.counts),
        ...(contentTruncated ? { truncated: true } : {}),
        ...(mode !== 'excerpt' ? { content_mode: mode } : {}),
      },
    };

    const erasable = {
      on_behalf_of: (ev.on_behalf_of ?? []).map((a) => ({ kind: a.kind, id: this.#humanHandle(a) })),
      delegation_chain: (ev.delegation_chain ?? []).map((a) => ({ kind: a.kind, id: this.#humanHandle(a) })),
      input_summary: contentIn.text,
      output_summary: contentOut.text,
      attribution_evidence: null,
      ext: extValue,
      user_agent: hint.user_agent ?? null,
      // E1: human approval for a sensitive action. The approver becomes a keyed handle — the
      // raw identifier never leaves the customer's boundary.
      authorization: ev.authorization?.approval_id
        ? {
            approval_id: ev.authorization.approval_id,
            approver: ev.authorization.approver ? makeHandle(this.handleKey, String(ev.authorization.approver)) : null,
            policy_id: ev.authorization.policy_id ?? null,
            ticket: ev.authorization.ticket ?? null,
            approved_at: ev.authorization.approved_at ?? null,
            ...(bindingOf(ev.authorization.binding) ? { binding: bindingOf(ev.authorization.binding) } : {}),
          }
        : null,
    };

    return sealRecord(fields, erasable);
  }

  #rollup(ev) {
    const principal = this.#principalValue(ev) ?? '(none)';
    const hour = new Date(ev.observed_at);
    hour.setUTCMinutes(0, 0, 0);
    const hourIso = hour.toISOString();
    const key = [ev.principal_kind, principal, ev.action.target_system ?? '', ev.action.action_type, hourIso].join('|');
    let entry = this.rollups.get(key);
    if (!entry) {
      entry = {
        principal_kind: ev.principal_kind,
        principal,
        system: ev.action.target_system ?? null,
        action_type: ev.action.action_type,
        hour: hourIso,
        count: 0,
        entities: new Set(),
      };
      this.rollups.set(key, entry);
    }
    entry.count += 1;
    if (ev.action.target_entity_id) {
      // Distinct count only. Entity ids are keyed-hashed so the count cannot be reversed.
      entry.entities.add(makeHandle(this.handleKey, String(ev.action.target_entity_id)));
    }
  }

  /** Seal pending records and rollups into one signed batch and spool it. */
  flush() {
    if (this.pending.length === 0 && this.rollups.size === 0) return null;
    const batchSeq = this.spool.nextSeq();
    const rollups = [...this.rollups.values()].map((r) => ({
      principal_kind: r.principal_kind,
      principal: r.principal,
      system: r.system,
      action_type: r.action_type,
      hour: r.hour,
      count: r.count,
      distinct_entities: r.entities.size,
    }));
    const batch = buildBatch({
      collectorId: this.collectorId,
      batchSeq,
      records: this.pending,
      rollups,
      createdAt: this.clock().toISOString(),
      privateKeyPem: this.privateKeyPem,
      seal: this.seal,
    });
    this.spool.enqueue(batch);
    this.pending = [];
    this.rollups.clear();
    return batch;
  }

  /**
   * Send spooled batches in order. transport(batch) must resolve to { ok: boolean }.
   * A batch is acknowledged (removed from the spool) only on ok. Stops at the first failure.
   */
  async drain(transport) {
    let sent = 0;
    for (const queued of this.spool.list()) {
      // A batch queued before sealing was switched on (an upgrade, or an outage that outlasted the sealing deadline) is
      // re-signed with its seal before it is sent. Its records and its creation time are unchanged; only the envelope
      // gains the seal, so it is accepted instead of being refused for lacking one.
      const batch = this.seal && !queued.seal ? this.#sealQueued(queued) : queued;
      const res = await transport(batch);
      if (!res || !res.ok) {
        return { sent, remaining: this.spool.count(), error: res?.error ?? 'transport failed' };
      }
      this.spool.ack(batch.batch_seq);
      sent += 1;
    }
    return { sent, remaining: 0, error: null };
  }

  #sealQueued(batch) {
    return buildBatch({
      collectorId: batch.collector_id,
      batchSeq: batch.batch_seq,
      records: batch.records,
      rollups: batch.rollups,
      createdAt: batch.created_at,
      privateKeyPem: this.privateKeyPem,
      seal: true,
    });
  }

  /** What leaves the boundary, stated plainly for the DPO. */
  explain() {
    return {
      collector_id: this.collectorId,
      leaves_boundary: {
        full_records: {
          when: 'principal is non-human, inventoried, a candidate, or the record type is agent-specific',
          fields: ['tenant_id', 'observed_at', 'source.*', 'principal (human as handle)', 'agent_hint.*', 'action.*', 'resources_touched', 'correlation.*', 'model', 'quality', 'redaction counts'],
          erasable: ['on_behalf_of (handles)', 'delegation_chain (handles)', 'input_summary (redacted)', 'output_summary (redacted)', 'ext (redacted)', 'user_agent'],
          never: ['raw human identifiers', 'display names', 'unredacted text', 'raw payloads', 'the handle key'],
        },
        obo_window_records: {
          when: 'human inside an agent session window (expires at 7 days unless attributed by the control plane)',
          same_fields_as: 'full_records',
        },
        rollups: {
          when: 'all other human activity',
          fields: ['principal (handle)', 'system', 'action_type', 'hour', 'count', 'distinct_entities (keyed count)'],
          never: ['entity ids', 'content', 'per-event timestamps'],
        },
      },
      redaction_profile: REDACTION_PROFILE_ID,
      stats: { ...this.stats },
      pending_records: this.pending.length,
      spooled_batches: this.spool.count(),
    };
  }
}

function mergeCounts(...maps) {
  const out = {};
  for (const m of maps) {
    for (const [k, v] of Object.entries(m)) out[k] = (out[k] ?? 0) + v;
  }
  return out;
}

// PRO-5: what the approval was given for, so the engine can check it covers the action. Every field is optional; an approval
// that carries none is "present, binding not recorded".
export function bindingOf(b) {
  if (!b || typeof b !== 'object' || Array.isArray(b)) return null;
  const amount = b.max_amount_minor;
  const out = {
    target_system: b.target_system ?? null,
    target_entity_id: b.target_entity_id ?? null,
    action_type: b.action_type ?? null,
    max_amount_minor: Number.isSafeInteger(Number(amount)) && amount !== null && amount !== '' ? Number(amount) : null,
    currency: b.currency ? String(b.currency).toUpperCase() : null,
    expires_at: b.expires_at ?? null,
    policy_version: b.policy_version ?? null,
  };
  // PRO-37: an approval for an exact production change. All optional and left out when not stated, so older approvals are sealed exactly as before.
  // PRO-129: how many actions the approval may cover. A whole number from 1 up; anything else is left out, so the approval states no limit.
  const extra = { environment: textOrNull(b.environment), resource: textOrNull(b.resource), operation: textOrNull(b.operation), change_digest: textOrNull(b.change_digest)?.toLowerCase() ?? null, risk_ref: textOrNull(b.risk_ref), break_glass: b.break_glass === true ? true : null, max_uses: positiveIntOrNull(b.max_uses) };
  for (const [k, v] of Object.entries(extra)) if (v !== null) out[k] = v;
  return Object.values(out).some((v) => v !== null) ? out : null;
}
const textOrNull = (v) => (typeof v === 'string' && v.trim() ? v.trim() : null);
const positiveIntOrNull = (v) => (v !== null && v !== undefined && v !== '' && Number.isSafeInteger(Number(v)) && Number(v) >= 1 ? Number(v) : null);

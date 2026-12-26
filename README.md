# Provantix Agent SDK

Agent-side emitter for [Provantix](https://www.provantix.tech), the telemetry layer for
enterprise AI agents. Agents you control emit **Agent Action Records (AAR)** or plain
**OTel GenAI spans**, and the SDK turns them into signed, hash-chained batches that ship
through the `/v1/batches` endpoint. Agent telemetry inherits the full integrity model:
per-field salted commitments, chains, daily roots and offline-verifiable exports.

No dependencies. Node 20+.

## Install

Published on npm:

```bash
npm install @provantix/agent-sdk
```

Docs: [docs.provantix.tech/ingest/node-sdk](https://docs.provantix.tech/ingest/node-sdk).
Full API reference: [docs.provantix.tech/reference/api](https://docs.provantix.tech/reference/api).

## Quick start

Register an emitter in the Provantix app (Setup page, or admin API — the private key is
shown once, store it securely):

```js
import { AgentEmitter } from '@provantix/agent-sdk';

const emitter = new AgentEmitter({
  emitterId: 'emi_01j…',           // from registration
  tenantId: 'tenant_…',            // your organization
  privateKeyPem: '-----BEGIN PRIVATE KEY-----\n…',
});

// Option A: emit OTel spans carrying GenAI attributes (OpenTelemetry JS SDK SpanExporter-shaped objects)
emitter.emitOtelSpan(span, { agent: { vendor: 'otel', vendorAgentId: 'support-copilot' } });

// Option B: build an Agent Action Record directly
import { buildAAR } from '@provantix/agent-sdk';
emitter.emitAAR(buildAAR({
  tenantId, emitterId, system: 'internal-tools',
  agent: { vendor: 'acme', vendorAgentId: 'agent-42' },
  action: { type: 'execute', targetSystem: 'erp', targetEntityId: 'po-123' },
}));

await emitter.flushAndDrain('https://app.provantix.tech');
```

## How attribution connects telemetry to your agent

Create the agent once with matching `vendor` + `vendor_agent_id`:

```bash
curl -X POST https://app.provantix.tech/v1/agents \
  -H "authorization: Bearer …" -H "content-type: application/json" \
  -d '{"display_name":"Support Copilot","vendor":"otel","vendor_agent_id":"support-copilot"}'
```

Every record the emitter ships then attributes at **0.95 confidence by
`explicit_platform_id`** (`agent_hint.vendor` + `agent_hint.vendor_agent_id`). If no agent
matches, the record is still stored, chained and verifiable, as `unknown`, and shows up in
the candidates/findings flow.

## OTel GenAI mapping

| OTel span | AAR |
|---|---|
| `gen_ai.operation.name`: chat / generate_content / text_completion / embeddings | `call_model` |
| `gen_ai.operation.name`: execute_tool (+ `gen_ai.tool.name`) | `call_tool` |
| `gen_ai.operation.name`: invoke_agent | `call_agent` |
| `gen_ai.system`, `gen_ai.request/response.model` | `model.provider`, `model.model_id` |
| `gen_ai.usage.input/output_tokens` | `model.tokens_in/out` |
| span start/end | `model.latency_ms`, `observed_at` |
| trace/span/parent ids, `gen_ai.conversation.id` | `correlation.*` |
| `status.code == ERROR` | `quality.outcome = failure`, `error_class = status.message` |
| `gen_ai.agent.id`, `service.name` | `agent_hint.vendor_agent_id` |
| server/db peer attributes | `action.target_system` |

Spans without `gen_ai.*` attributes are ignored (return `null`), route them to your normal
trace backend.

## Target system contract

`action.targetSystem` is the **stable name of the system the action touched** — the same
value across every run, e.g. `cruzclaw-backend`, `salesforce`, `internal-tools`. It is the
grouping key for reach, coverage and cost, so a per-run or per-object id mints a new
"system" on every run and breaks all three.

- **Never put a GUID or ULID in `targetSystem`.** The SDK warns loudly when it sees one.
  The control plane keeps the record (it is still evidence) but raises a
  `data_health.guid_target_system` finding until the emitter is fixed.
- **Per-run or per-object ids go in `action.targetEntityId`** (stored as
  `target_entity_id`). One stable system, many distinct entities.

Before / after:

```js
// Wrong: every run appears as a new system
buildAAR({ …, action: { type: 'execute', targetSystem: run.id } });

// Right: stable system name, run id in the entity slot
buildAAR({ …, action: { type: 'execute', targetSystem: 'cruzclaw-backend', targetEntityId: run.id } });
```

## Location (0.3.0)

Say where the emitter runs and what it acts on, as short codes, and Provantix shows it in Investigate as declared:

```js
const emitter = new AgentEmitter({
  emitterId, tenantId, privateKeyPem,
  location: { runtime: { provider: 'aws', region: 'eu-west-1' }, target: { region: 'us-east-1' } },
});
```

With no `location` the emitter reads the cloud region it runs in (`AWS_REGION`, `GOOGLE_CLOUD_REGION`, `FLY_REGION`, `VERCEL_REGION`) when one is set. `buildAAR({ location })` overrides it for one action. The location is inside the sealed record, so the seal covers it. Only a provider, region, zone and country are kept; a city or address is dropped before sealing.

## Configuration: the feature flag variant a step ran under (0.4.0)

Say which feature flags a step ran under and the variant each served, and Provantix shows them beside the step, keeps evaluation windows under different variants apart, and, after a rollback, checks that the same cohort is on the expected variant:

```js
emitter.emitAAR(buildAAR({
  tenantId, emitterId, system: 'openai',
  agent: { vendor: 'acme', vendorAgentId: 'support-bot' },
  action: { type: 'call_model', targetSystem: 'llm' },
  correlation: { traceId, spanId },                       // the same traceId on every step of one run
  configuration: [{ flag: 'new-prompt', variant: 'v2', provider: 'launchdarkly' }],
}));
```

At most ten flags per step. A variant is a string, a number or a boolean, kept as text; anything else is refused when you call `buildAAR`, because a flag value can be large or sensitive. The OpenTelemetry exporter reads the same thing from `feature_flag.key`, `feature_flag.result.variant` and `feature_flag.provider.name` on a span, or on its `feature_flag.evaluation` events, the way the hosted intake does. Provantix records what you say the step ran under. It does not know whether the flag changed anything.

Give every step of one run the same `traceId`. Expected steps and recovery checks group a run by it.

## Sealed batches (0.2.0)

From 0.2.0 the emitter signs a second, smaller statement with every batch: the hash of each record in it. This is the **batch seal**. It lets an auditor check, with your emitter's public key and without trusting Provantix, that the emitter itself vouched for exactly these records. It survives erasure, because a record hash never contained a value that is later erased.

Sealing is on by default. Nothing in your code changes:

```js
const emitter = new AgentEmitter({ emitterId, tenantId, privateKeyPem, spoolDir: '.spool' });
// seal: true is the default; pass seal: false only to match a platform that does not know seals yet
```

**Upgrading.** Upgrade to 0.2.0 and redeploy. Sealed batches are accepted alongside unsealed ones, so you can upgrade emitter by emitter. A batch whose seal does not match its records is refused as `seal_invalid`, which in practice means a bug or a tampered batch, not a configuration problem.

**The deadline.** Provantix accepts unsealed batches only until the end of the notice period it sends you (90 days from the notice). After that an unsealed emitter is refused and its source shows "telemetry paused, SDK upgrade needed". Pilot and trial sources are exempt. The deadline is judged on when a batch was created, and 0.2.0 seals whatever an older version had queued on the host when it next sends, so upgrading loses nothing a paused emitter had stored up. Until then an emitter that seals and later stops raises the finding "Batches lost their seal".

**Your key matters.** The proof is independent of Provantix only if the public key an auditor checks against came from you, not from Provantix. If you registered your own key (recommended), keep a copy of the public key and give it to your auditor. If Provantix generated the key, it once held the private key, and the proof is only Provantix's own attestation.

## Verifying an export

`verifier/` is the standalone export verifier, the same one the platform's own checks are tested against. It needs no network, no account and no installs (Node 20+, or Python 3 with only the standard library).

```bash
# Download the keys Provantix signs exports with, then check an unzipped export against them
curl -O https://app.provantix.tech/.well-known/provantix-export-keys.json
node verifier/verify-export.mjs <export-folder> --keys provantix-export-keys.json

# Also check the emitter's own seals against the public key you hold (the strongest check)
node verifier/verify-export.mjs <export-folder> --keys provantix-export-keys.json --emitter-keys emitter-public.pem

# Python gives the same answers
python3 verifier/python/verify_export.py <export-folder> --emitter-keys emitter-public.pem
```

It checks integrity (hashes, chain links, daily roots), the Provantix export signature against the published keys, and each record's emitter seal. Exit code 0 means verified; 1 failed integrity; 2 bad usage; 3 consistent, but authenticity was not established (unsigned, no keys given, an unknown key). Integrity alone can be recomputed by whoever edits an export, so a result of 3 is not a pass. See `verifier/README.md` and `verifier/FORMAT.md`, and `verifier/vectors/` for known-good and known-bad exports.

## Decision evidence: why the agent chose this

When an agent decides something with consequences (restart a service, roll back a deploy, issue a refund), record why, before acting:

```js
import { buildDecisionAAR, decisionRef, buildAAR } from '@provantix/agent-sdk';

const decision = buildDecisionAAR({
  tenantId, emitterId, system: 'sre-runtime', agent: { vendor: 'acme', vendorAgentId: 'sre-agent' },
  targetSystem: 'payments-prod', taskId: 'INC-4821', correlation: { traceId },
  hypothesis: { summary: 'Latency began at the 14:02 deploy', evidence: [{ ref: 'metric://p99/payments', kind: 'metric' }] },
  candidates: [{ id: 'c1', action: 'roll back deploy 41' }, { id: 'c2', action: 'scale out the pool' }],
  selected: { candidateId: 'c1', actionId: 'act_7' },
  rejected: [{ candidateId: 'c2', reason: 'would not remove the cause' }],
});
emitter.collector.ingest(aarToSourceEvent(decision.aar, emitter));

// the action's own record points back at the decision
const action = buildAAR({ /* ... */ ext: { decision_ref: decisionRef(decision.decision) } });
```

Give related decisions the same `taskId` (an incident or ticket id): the Incidents page groups on it. Pass `intentRef: { ref: 'ticket://INC-4821', kind: 'ticket' }` for the instruction the decision answers, and `modelRef: { modelId, provider, modelVersion, invocationRef }` for the model behind it. Both are references, never the instruction or the prompt. What is kept is short summaries and references (a metric id, a ticket, a hash), capped in length. What is refused: anything that looks like a credential, and any field the contract does not name, so a raw prompt or a reasoning trace cannot ride along by accident. Leave out what the agent did not say (`hypothesis`, `rejected`, a risk reference): it is then shown as not recorded, and nothing writes it for you. A decision is what the agent said it considered. It does not show the reasoning was sound, or that the action happened as chosen.

## Control decision evidence: what an enforcement tool decided

If you run the enforcement side (an agent gateway, a runtime security product, a policy engine, an approval step), record each verdict so Provantix can compare it with what happened:

```js
import { buildControlDecisionAAR, controlRef, buildAAR } from '@provantix/agent-sdk';

const control = buildControlDecisionAAR({
  tenantId, emitterId, system: 'agent-gateway', agent: { vendor: 'acme', vendorAgentId: 'sre-agent' },
  enforcer: { name: 'agent-gateway', version: '2.1' }, verdict: 'deny', policy: { id: 'prod-changes', version: '7' },
  reason: 'exposes a bucket to the internet', actionId: 'act_7',
  proposed: { targetSystem: 'payments-prod', toolName: 'open_firewall' }, correlation: { traceId },
});
emitter.collector.ingest(aarToSourceEvent(control.aar, emitter));

// where the agent's own record can carry it, a pointer makes the join exact
const action = buildAAR({ /* ... */ ext: { control_ref: controlRef(control.control) } });

// For a record of an attempt rather than an action that ran:
const blocked = controlRef(control.control, { stage: 'blocked' }); // or 'requested'; 'executed' is explicit
```

A pointer's optional `stage` is `requested`, `blocked` or `executed`; absent keeps the original meaning, `executed`. A requested or blocked record, or one with a failed outcome, is reported as an attempt rather than proof that a denied action ran. A destination system's own confirmation overrides that attempt classification.

The verdict is one of `allow`, `ask`, `deny` or `steer` (map your tool's words onto these: block is deny, require approval is ask). The enforcer and the policy are required, because a verdict nobody can trace to a rule is not evidence. Anything that looks like a credential, and any field the contract does not name (a raw prompt, a tool's full arguments), is refused. A verdict is the enforcement tool's own statement: it is not proof the control worked, and a denied action with no record is "no record seen", not "it did not happen".

## Decision context: what the model was shown (0.7.0)

In a dispute the question after "what did the agent do?" is "what had it been shown?". This option keeps that for actions that change something. It is off unless you turn it on.

```js
import { AgentEmitter, buildAAR, newContextKey, FileContextStore } from '@provantix/agent-sdk';

const key = newContextKey();               // 32 bytes: keep it with your other secrets
const emitter = new AgentEmitter({ /* ... */ decisionContext: { key, store: new FileContextStore('./context') } });

const { context } = await emitter.emitWithContext(
  buildAAR({ /* ... */ action: { type: 'send', targetSystem: 'mail' } }),
  [
    { from: 'system', text: systemPrompt },
    { from: 'user', text: question },
    { from: 'document', name: 'invoice-771.pdf', text: invoiceText },
    { from: 'model_output', text: modelReply },
  ],
);
```

`from` is one of `system`, `user`, `assistant`, `tool_result`, `document` or `model_output`.

- **Stays with you:** the text and the key. The text is encrypted (AES-256-GCM) and written to your storage. `FileContextStore` writes files; any object with async `put(ref, bytes)`, `get(ref)` and `delete(ref)` works.
- **Goes to Provantix, sealed with the action's record:** the SHA-256 and size of the encrypted copy, and for each part who it came from, its name and its length. Names leave your side, so put no content in them.
- **Not redacted:** the saved copy is what you passed, so that it shows what the model was shown.
- **Erasing:** `await emitter.eraseContext(context.ref, { system: 'mail', reason: 'erasure request' })` deletes the copy and records that it was deleted. The record and its export still verify.
- **Checking:** `node node_modules/@provantix/agent-sdk/src/check-context.mjs <export directory> <directory of saved copies> --key-file <file>`. Run the export verifier too: this checks the copies, not that the export is complete or signed.

What it shows: what your code passed, unchanged since. It does not show that the model used it, that it was true, or that your code passed everything. Lose the key and the copies cannot be read.

## Evidence is never rewritten

No UPDATE or DELETE on `records`, `batches` or any chain table — not to fix a name, not to
remove a test row, never. Stored evidence is hash-chained and rooted; changing it breaks
verification for every later record on the same chain. Display problems are fixed in the
alias layer or at the emitter; integrity problems are never traded for cosmetics.

## Files

- `src/aar.mjs` — AAR builder + validator (action enums, data classes, actor kinds)
- `src/otel.mjs` — OTel GenAI span → AAR reference mapping
- `src/emitter.mjs` — `AgentEmitter`: gate, handles, redaction, batching, signing, spool, drain
- `test/emitter.test.mjs` — unit tests + integration through a real control plane
  (ingest → attribution → reporting → export verify)
- `examples/emit-demo.mjs` — end-to-end demo against a running app
- `verifier/` — the standalone export verifier (Node and Python), its format notes and test vectors

## Run tests

```bash
npm test        # node --test test/*.test.mjs
node examples/emit-demo.mjs
```

## License

MIT, see [LICENSE](./LICENSE).

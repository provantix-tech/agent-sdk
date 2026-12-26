# Changelog

## 0.7.0

Backward-compatible addition. It is off unless you turn it on, so existing emitters need no code change.

- **Decision context.** `new AgentEmitter({ ..., decisionContext: { key, store } })` and `await emitter.emitWithContext(aar, parts)` keep what the model was shown when it took an action that changes something. The text is encrypted on your side with your key and written to your storage; Provantix never receives it. The sealed record gets the SHA-256 of the encrypted copy and the list of sources (who each part came from, its name, its length), in `ext.decision_context`, so existing verifiers check it unchanged. An action that only reads keeps nothing. If saving the copy fails, or it is over the limits (200 parts, 1,000,000 characters), the action is still recorded and says the context was not kept.
- **Erasure.** `emitter.eraseContext(ref, { system, agent, reason })` deletes a saved copy and records the deletion. The action's record is unchanged and still verifies.
- **Checking.** `checkDecisionContext({ records, store, key })`, or `node node_modules/@provantix/agent-sdk/src/check-context.mjs <export> <saved copies> --key-file <file>`, reports each copy as matching, changed, missing, erased or unreadable.
- New exports: `newContextKey`, `FileContextStore`, `openContext`, `checkDecisionContext`, `changesSomething`, `CONTEXT_SOURCES`, `CONTEXT_LIMITS`.

## 0.6.1

Backward-compatible additions from the first outside integration. Existing emitters need no code change.

- **Batch receipt.** `emitter.receipt(baseUrl, batchSeq)` asks the platform whether a batch the emitter shipped was stored, signing the request with the emitter's own key: no admin token. It resolves the batch's bookkeeping (records accepted and rejected, the digest the platform holds, the seal key and time, any refusal recorded for that sequence, the highest sequence stored), or `null` when no such batch is stored, and throws on any other failure. It never returns a record or any content. The platform side (`GET /v1/batches/<emitter>/<seq>/receipt`) is live; a request signed more than five minutes from the server's clock is refused.
- **Task on a control decision.** `buildControlDecisionAAR({ taskId })` records the task the decision was made for, as `task_id` in the sealed decision, so decisions and the paired action can be grouped by task. It is optional, limited like the other references, refused if it looks like a credential, and takes no part in the join, which stays the action id.
- The action type of a control decision is still `unknown` (it is not an action on a target) and the operation is still `control_decision`; the product now shows these records as "control decision" in the record detail.

## 0.6.0

Backward-compatible additions: an evidence label for test, replay, mock and simulated records, and a use limit on an approval. This release also carries everything in 0.5.0, which was prepared in the public repository but never published to npm, so the last version on npm before this one is 0.4.1. Existing emitters need no code change.

- **Evidence kind.** `buildAAR({ evidenceKind })` takes `test`, `replay`, `mock`, `simulated` or `operational` and writes it as `ext.evidence_kind`, inside the sealed record. A record that states none is operational, as before. The hosted service keeps a test, replay, mock or simulated record apart from real activity (it is not counted in reach, cost, coverage or findings) and refuses any other word. An unknown word throws here. Existing emitters need no code change.

- **Approval use limit.** An approval's `binding` accepts `max_uses`, how many actions it may cover (a whole number from 1 up; anything else is left out). An approval for an exact production change covers one action by default on the hosted service, for approvals first seen from 17 December 2026; state `max_uses` for a batch approval. Existing emitters need no code change.
- The tests that compare the SDK with the platform (the hosted intake, the location rules and the refund scenario) skip when the Provantix monorepo is not beside the SDK, so `npm test` passes on the SDK on its own. Nothing under `src/` changes.

## 0.5.0

Never published to npm on its own: its changes ship in 0.6.0.

Backward-compatible additions: provider-project cost evidence, control attempt stages, and configurable tool-content retention. Existing emitters need no code change unless they use the new options.

- **Provider projects.** `provider_project` is a standard cost tag, read from `provantix.provider.project` on OTLP spans/resources or supplied through `tags` on `buildAAR`. It splits Provantix's records against the provider's own project in reconciliation and is available in cost breakdowns and statements. Send only a project, workspace or key name/id, never a secret; credential-shaped values are refused before sealing.

- **Control attempt stages.** `controlRef(control, { stage })` accepts `requested`, `blocked` or `executed`. A requested or blocked pointer, or a joined record whose outcome is failure, is an attempt rather than proof that a denied action ran. An absent stage keeps its original meaning (`executed`). `CONTROL_STAGES` is exported; invalid stages are refused. Destination confirmation still overrides an attempt classification in the hosted comparison.

- **A setting for what to keep of tool arguments and results: `contentMode`.** `new AgentEmitter({ ..., contentMode })` takes `'excerpt'` (the default, and what every emitter did before: a redacted excerpt of up to 2 KB, as readable text), `'hash'` (no text: the SHA-256 and byte length of each in `ext.content_hashes`, the shape the hosted intake writes; the text is read in memory to count what the redaction would remove, which still drives the data classes, and to hash it, and is not kept) or `'none'` (nothing about the payload: no text, no hash, no counts). It applies to tool arguments, tool results and anything passed as `content`, and so to an OpenTelemetry span's tool text. When it is not the default the mode is written on the record as `redaction.content_mode`; a record without it was captured as an excerpt. A record sealed in `hash` or `none` mode still verifies and its export still verifies offline. `CONTENT_MODES` is exported. Existing emitters are unchanged. In `hash` and `none` mode the record view shows no excerpt and semantic search has no summary to index for those records.

## 0.4.1

- **A first run with a `spoolDir` that does not exist yet no longer fails.** In 0.4.0 (and earlier versions that persisted the handle key), `new AgentEmitter({ spoolDir })` failed with `ENOENT` on `handle-key.bin.tmp` when the directory had not been created: the key was written before the spool created the directory. The directory is now created first. Nothing else changes.

## 0.4.0

Everything since 0.3.0. Nothing is removed or renamed, so an existing emitter keeps working as it is; upgrade with `npm install @provantix/agent-sdk@0.4.0`. Where a feature needs the platform to know it (decision and control evidence, exact-change approvals, cost tags, token kinds, configuration), the platform has accepted all of it already.

- **Configuration: the feature flag variant a step ran under.** `buildAAR({ configuration: [{ flag, variant, provider? }] })` states the feature flags a step ran under and the variant each served, at most ten. A variant is a string, a number or a boolean, kept as text; anything else is refused when you write it. The OpenTelemetry exporter now reads the same from `feature_flag.key`, `feature_flag.result.variant` and `feature_flag.provider.name` on a span, or on its `feature_flag.evaluation` events, with the same code the hosted intake uses, so a step is described the same way however it arrives. Provantix shows the variant on the run, keeps evaluation windows under different configurations apart, and checks, after a control system reports a rollback, that the same cohort is on the expected variant. Give every step of one run the same `correlation.traceId`: expected steps and recovery checks group a run by it.
- **The OpenTelemetry exporter no longer imports files outside the package.** In 0.3.0, `src/otel.mjs` imported modules that exist only in the Provantix repository (`../../../ledger/packages/aar-schema/src/...`), so an installed copy could not load the OTel mapping, which `index.mjs` re-exports. The modules it needs (`delegation`, `tool-payload`, `usage`, `tags`, `configuration`) are now vendored in `src/vendor/`, and a test fails if any file the package ships imports outside `src/`.

- **The source's own cost, and framework metadata.** `buildAAR({ model })` accepts `reportedCostUsd` (and `reportedCostBy`): what the source says the call cost, in US dollars. Provantix keeps it as reported by that source beside its own estimate and never in its place. The OpenTelemetry mapping reads it from `provantix.usage.cost_usd` only; other cost attributes do not state a unit and are not read. A standard tag name set as run metadata (`langsmith.metadata.department`, `traceloop.association.properties.department`, or a `metadata` JSON attribute) is read as a tag. Needs a Provantix that keeps source-reported cost; an older one ignores the field.

- **Cost tags.** `buildAAR({ tags })` takes the tags a source states about a call: department, cost center, product, project, environment, or any other name (`{ department: 'sales', region: 'emea' }`). They are kept in the record as stated. The OpenTelemetry mapping reads them from the span attributes `provantix.cost.department`, `.cost_center`, `.product`, `.project`, `.environment`, any `provantix.tag.<key>`, and `deployment.environment.name` for the environment, the same as the hosted intake. A tag a source states wins over one an admin sets on the agent. Left out, a call is unallocated for that dimension, never guessed. Needs a Provantix that resolves cost tags; an older one keeps them in the record and ignores them.

- **Token kinds on a model call.** `buildAAR({ model })` accepts `tokensCacheRead`, `tokensCacheWrite`, `tokensReasoning`, `serviceTier` (`standard`, `batch`, `priority` or `flex`) and `usageBasis`, kept in the record only when given. `tokensIn` is all input tokens including the cached part, and `tokensOut` all output including reasoning. The OpenTelemetry mapping reads the cache, reasoning and tier attributes (`gen_ai.usage.cache_read.input_tokens`, `gen_ai.usage.cache_creation.input_tokens`, `gen_ai.usage.reasoning.output_tokens` and the names other instrumentations use) and adds up a provider that reports its input without the cache (Anthropic), so the figures mean the same for every provider. Left out, they read as not recorded, never zero. Needs a Provantix that prices each token kind; an older one stores them and ignores them.

- **Exact-change approvals.** An approval can now say the exact production change it was given for: `authorization.binding` accepts `environment`, `resource`, `operation`, `change_digest`, `risk_ref` and `break_glass` (an emergency route, which is recorded as one and never shown as an ordinary approval). The action says what it changed with `ext: { mutation: buildMutation({ environment, resource, change }) }`, and `changeDigest(change)` computes the same digest on the approval side. `buildMutation` and `changeDigest` are new exports. The change itself is never kept, only its digest. An approval that states none of the new fields is checked exactly as before. The vendored `collector.mjs` is synced from the engine.
- **Instruction and model references on a decision.** `buildDecisionAAR` accepts `intentRef` (the instruction or ticket the decision answers: `ref`, optional `sha256` and `kind`) and `modelRef` (the model invocation behind it: `modelId`, optional `provider`, `modelVersion`, `invocationRef`). References only: the instruction and the prompt are not kept, and a credential or an unnamed field is refused. Left out, they read as not recorded.
- **Control decision evidence.** `buildControlDecisionAAR({ ... })` records what an enforcement tool decided about an action an agent proposed: the verdict (`allow`, `ask`, `deny` or `steer`), the enforcer, the policy and its version, a short reason, what was proposed, and an action id when there is one. `controlRef(control)` gives the pointer an action's own record can carry (`ext: { control_ref }`) so Provantix joins them exactly. Also exported: `CONTROL_VERSION`, `CONTROL_VERDICTS` and `CONTROL_LIMITS`. Credentials and any field the contract does not name (a raw prompt, a tool's full arguments) are refused. Needs a Provantix that compares control decisions (the format is unchanged: it travels in the record's sealed `ext`).
- **Decision evidence.** `buildDecisionAAR({ ... })` records why an agent chose an action, before it acts: a hypothesis with the evidence it cites, the candidate actions, the one selected, what was rejected and why, and a risk reference. `decisionRef(decision)` gives the pointer to put on the action's own record (`ext: { decision_ref }`), so the two records cite each other. Also exported: `DECISION_VERSION`, `DECISION_SOURCES` and `DECISION_LIMITS`. Text is kept short, as summaries and references; anything that looks like a credential, and any field the contract does not name (a raw prompt, a reasoning trace), is refused. What the agent did not say reads as not recorded. Needs a Provantix that shows decision evidence (the format is unchanged: it travels in the record's sealed `ext`).
- **Approval binding.** An approval can say what it was given for: `authorization.binding = { target_system, target_entity_id, action_type, max_amount_minor, currency, expires_at, policy_version }`, or the matching `provantix.approval.*` span attributes. Provantix then shows "approval present" and "authority verified" separately. Every field is optional. Records without a binding keep working and read as "present, binding not recorded". Requires a Provantix with approval binding; an older one stores the binding with the record and ignores it.

## 0.3.0

- **Spool size.** `new AgentEmitter({ spoolMaxBytes })` sets how much the on-disk queue may hold while ingest is unreachable. The default stays 2 GiB; `null` removes the limit, for a customer-run Provantix with no volume restrictions (the disk is then the only limit).
- **Location.** `new AgentEmitter({ location })` says where the emitter runs and what it acts on, as short codes: `{ runtime: { provider, region, zone, country }, target: { region, country } }`. With no setting it reads the cloud region it runs in (`AWS_REGION`, `GOOGLE_CLOUD_REGION`, `FLY_REGION`, `VERCEL_REGION`) when one is set. `buildAAR({ location })` overrides it for one action. The location is part of the sealed record, so the seal and the batch signature cover it, and Provantix shows it as declared. Nothing finer than a country is kept: a city, an address or free text is dropped before sealing, and the platform refuses a record that carries one.
- The vendored `collector.mjs` is synced from the engine (it carries `location` into the record fields).
- Requires a Provantix that accepts location, which every current platform does. A record without a location is unchanged.

## 0.2.0

- **Sealed batches.** The emitter signs the hash of every record in each batch (the batch seal) and adds it to the envelope, which moves to version 1.1. On by default; `seal: false` restores the unsealed 1.0 batch. An auditor can check the seal with the emitter's public key, without trusting Provantix, and it still verifies after a person's data is erased.
- Batches queued by an older version are sealed when 0.2.0 sends them (same records, same batch number, same creation time), so an emitter paused at the deadline can be upgraded without losing what it queued.
- Also in this release, from work done since 0.1.1 that was not yet published: approvals mapped into the record's `authorization` block (`provantix.approval.*` attributes), the delegation chain rebuilt from span parentage, tool arguments, results, data classes and the external recipient on records, an OpenTelemetry SpanExporter for one-line instrumentation, the stable target-system contract for run ids, and runnable examples. If you run 0.1.1 in production, check these against your setup before upgrading.
- The vendored `batch.mjs` and `collector.mjs` are synced from the engine. A test fails if they drift.
- Requires a Provantix that accepts seals. Sealed batches are accepted by every current platform; unsealed batches will be refused after the notice period Provantix sends.

## 0.1.1

- Vendor the integrity modules so the package is self-contained.

## 0.1.0

- First release: signed, hash-chained agent telemetry.

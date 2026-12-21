# SDK and APlane compatibility

The native-Falcon SDK release line requires an APlane signer release after
`v0.35.0` that includes the native-Falcon signer API contract. It is not
wire-compatible with APlane `v0.35.0` or earlier.

This boundary is intentionally fail-closed:

- `lsig_size` was replaced by the structured `lsig_resources` declaration;
- passthrough LogicSig slots must declare their selected-path resources;
- native Falcon foreign slots declare `pq_scheme: "f1"`; and
- signer-owned `/plan` output determines dummy transactions and authorization
  fee adjustments.

The same release removes the obsolete client-side minimum-fee option from the
prepared guarded APIs and requires `GuardedSignTarget` callers to provide the
selected LogicSig resource declaration. Upgrade the signer and SDK together.

APlane's policy implementation stores one `aplane.policy.v1` document per
file, each with a `.hmac` sidecar in the active store generation: a node
default, `default.json`, plus `policies/<selector>.json` for every key given a
policy of its own (the address on a signer node, the Witness Key ID on a
cosigner node). A key with no file of its own follows the node default; a key
with one is governed by that file alone. It does not read or migrate earlier
layouts. Operators prepare and apply documents through `apadmin policy check`
and `apadmin policy apply`; see the
[APlane policy guide](https://github.com/aplane-algo/aplane/blob/main/docs/USER_POLICY.md)
and [v1 format specification](https://github.com/aplane-algo/aplane/blob/main/docs/ARCH_POLICY.md#the-boundary).

The shipped cosigner default rejects every transaction type, so a held
cosigner key with no document of its own rejects `/sign/component` with HTTP
403, `code: "forbidden"`, and a `transaction_type:<type>` rule ID in the error
message until the operator applies a document for it. A key the node does not
hold returns HTTP 400 with `code: "bad_request"`. This applies to the
`cosigned2` flow. The existing Go, Python, and TypeScript SDKs handle these
responses without client API or signer wire-contract changes. Policy
provisioning remains an operator workflow outside the SDKs.

The SDKs read only the current signer wire and client file formats:

- Error classification relies on the wire `code` that every apsigner error
  response carries. A 403 maps to the locked error only for `code: "locked"`
  and to the signing-rejected error only for `code: "forbidden"`, and an
  error maps to key-not-found only for `code: "not_found"`. Any other code,
  including an empty one, surfaces as the generic signer API error with its
  status, code, and message. Message text is never inspected.
- `/keys` template provenance is read only from `template_provenance_status`
  and `template_provenance_note`; the `template_status` and
  `template_warning` aliases are gone.
- `endpoints.yaml` must declare `schema_version: 2`. `config.yaml` has no
  `schema_version`: like apshell, the SDKs refuse it as an unknown field.
- `/keys` and `/keytypes` carry a host account's contract as `host`, where it
  was `bounded_authorization`. `host.contract` is `bounded2`, `bounded3` or
  `plain1`. `spend_effects`, the fee ceilings and `layer3_policy` are in
  `host.bounds`, which a bounded account has and a `plain1` account (a plain
  host, which has no fee ceiling) doesn't; on `bounded2` `max_fee` is always
  present, and `0` is a ceiling of zero (see the `bounded3` note below for the
  optional ceilings). The cosigned helpers refuse an account with any other contract, or
  with bounds that contradict its contract, before any request. The SDK types
  follow: `HostInfo` and `HostBoundsInfo`, with the other `Bounded*Info` types
  renamed `Host*`, and the key's field is `Host` (Go) or `host` (Python,
  TypeScript).
- The `/sign/component` kind `bounded-base` is `base`, a `/sign/assemble`
  target's `bounded_runtime_args` is `runtime_args`, and the error codes
  `bounded_cosigner_required` and `bounded_rekey_target_not_listed` are
  `cosigner_required` and `rekey_target_not_listed`. The SDK constants follow,
  with no aliases. These need the matching signer release: an SDK from before
  this change cannot use cosigned accounts on a signer from after it, or the
  reverse.
- The `cosigner1` signing flow, the `user` component target kind, the
  `guarded` assembly target kind and the explicit-group signing API are gone.
  `cosigner1` is an unknown flow, so an SDK refuses such a key before sending
  anything; the string survives only as the cosigner contract label in
  `host.cosigner.contract`.
- The prepared cosigned API is renamed, with no aliases: `SignPreparedGuardedGroup`
  and `SimulatePreparedGuardedGroup` (and their context forms) are
  `SignPreparedCosignedGroup` and `SimulatePreparedCosignedGroup`; Python's
  `sign_prepared_guarded_group` and `simulate_prepared_guarded_group` are
  `sign_prepared_cosigned_group` and `simulate_prepared_cosigned_group`;
  TypeScript's `signPreparedGuardedGroup` and `simulatePreparedGuardedGroup` are
  `signPreparedCosignedGroup` and `simulatePreparedCosignedGroup`; and every
  `Guarded*` type is `Cosigned*`. No wire value changes.
- Bounded accounts are plain hosts: `aplane.falcon1024-b.v1` is retired, and a bounded
  account in `/keys` is `aplane.falcon1024.v1` or `aplane.ed25519.v1` with
  `host.contract` `bounded2`. The SDKs route on the contract and the
  signing flow, never the key type name, so no code changes; an Ed25519 bounded account
  may now have a cosigner and signs through `cosigned2` like a Falcon one.
- Key types may carry `boundary_schema`, the boundary file grammar a per-key
  type's requests take; it is absent on a plain host.
- `invalid_passphrase` is not a signer HTTP error code: no HTTP route takes a
  passphrase. `ErrCodeInvalidPassphrase` (Go), `ErrorCodes.InvalidPassphrase`
  (TypeScript) and `ERR_CODE_INVALID_PASSPHRASE` (Python) are gone.
- `/sign/assemble` targets carry no `kind`: every target is a cosigned
  account's, so `base_signatures` and `assembly_receipt` are required on each.
  `AssemblyTargetKind` and `AssemblyTargetKindBoundedCosigner` (Go), the
  `AssemblyTargetKind` type (TypeScript), `ASSEMBLY_TARGET_KIND_BOUNDED_COSIGNER`
  (Python) and the `kind` field of each language's assembly target are gone.
  The signer refuses a target that still sends `kind` as an unknown field.
- `/health` and `/status` carry no `protocol_version` and no
  `ready_for_signing` (`!signer_locked` gives the same answer on both: the
  signer reports `signer_locked: true` whenever it cannot sign), `/health` no
  `ssh_enabled` or `ipc_enabled` (both transports are mandatory), and `/keys`
  no top-level `count` (the length of `keys`). The `ProtocolVersion` type in
  each language is gone, with `ProtocolVersion`/`ReadyForSigning` on Go's
  `StatusResponse` and `ProtocolVersion`, `ReadyForSigning`, `SSHEnabled` and
  `IPCEnabled` on its `HealthResponse`, `protocolVersion` and
  `readyForSigning` on TypeScript's `StatusResponse`, and `protocol_version`
  and `ready_for_signing` on Python's. Go's `KeysResponse.Count` and the
  TypeScript `KeysResponse.count` are gone too. Read `SignerLocked` (Go),
  `signerLocked` (TypeScript) or `signer_locked` (Python) instead of the
  ready flag, and the length of the key list instead of the count.
- The `bounded1` signing flow is gone: a bounded or plain-host account without
  a cosigner advertises no `signing_flow` on `/keys` and `/keytypes` and signs
  through ordinary `/sign`. `SigningFlowBounded1` (Go) and
  `SIGNING_FLOW_BOUNDED1` (TypeScript and Python) are gone, and `bounded1` is
  now an unknown flow, so an SDK refuses such a key before sending anything.
- The `cosigned1` signing flow is replaced by `cosigned2`, with no aliases:
  `SigningFlowCosigned1` (Go) and `SIGNING_FLOW_COSIGNED1` (TypeScript and
  Python) are replaced by `SigningFlowCosigned2` / `SIGNING_FLOW_COSIGNED2`,
  and `cosigned1` is refused up front as an unknown flow. Upgrade the signer
  and SDKs in lockstep.
- Component cosigner-need checks now take the account's `host.cosigner.required_on`:
  `Component.NeedsCosigner()` is replaced by
  `Component.NeedsCosignerFor(requiredOn)` in Go,
  `componentNeedsCosigner(component)` by
  `componentNeedsCosignerFor(component, requiredOn)` in TypeScript, and
  `component_needs_cosigner(component)` by
  `component_needs_cosigner_for(component, required_on)` in Python (no aliases).
  In TypeScript, `CosignedSignTarget.cosignerRequiredOn` is now a required field.
- High-level send helpers (`SendPrepared` / `send_prepared` / `sendPrepared`)
  route each transaction of a `cosigned2` account by path against
  `host.cosigner.required_on`: paths outside `required_on` (such as `rekey_only`
  spends and Corridor listed rekeys) sign directly through `/sign` and return
  `Flow == ""` (`flow === ""` / `flow == ""`) when none of the account's transactions in the group needs the cosigner (when one does, every one of them is a cosigned target), while explicit cosigned helpers
  (`SignPreparedCosignedGroup` / `sign_prepared_cosigned_group` /
  `signPreparedCosignedGroup`) require at least one cosigned path.

Package source files retain placeholder versions. The publish workflow derives
the released Python and TypeScript package versions from the requested `vX.Y.Z`
tag, so the Git tag and package metadata in published artifacts remain the
version authority.

Sparse rotating recovery requires the matching signer change: status uses
`cached_entries` for the number of sparse records and `preparation` for readiness
at the last observation (`locating`, `preparing_successor`, `ready`, or
`unresolved`). Neither the observed stage nor the entry count measures complete
rotation history. No legacy `cached_stages` field is provided. The Python SDK
ignores fields it does not declare inside `/status` rotating entries and their
recovery state, and leaves `preparation` empty when the signer does not report
it.

Each key record in `/keys` and each key type in `/keytypes` carries
`valid_rekey_target` (`ValidRekeyTarget` in Go, `validRekeyTarget` in
TypeScript, `valid_rekey_target` in Python): whether an aplane key of this type
may be the signing authority an account is rekeyed to, its own account
included. On a key record it is the value the key recorded when it was
created, and on a key type it is the type's declaration. The same change adds
the error code `rekey_target_not_valid` (HTTP 403; `ErrCodeRekeyTargetNotValid`,
`ErrorCodes.RekeyTargetNotValid`, `ERR_CODE_REKEY_TARGET_NOT_VALID`): the
rekey target is an aplane key this signer holds that is not a valid rekey
target. It surfaces as the generic signer API error with that code, not as a
signing rejection. Both need a signer with the aplane change that adds
`valid_rekey_target`. An older signer does not report the field, and the SDKs
then read it as false. No SDK behaviour depends on either.

The agent role needs a signer with the aplane change that adds it. `/status`
carries `role`, the caller's role (`client` or `agent`); each key record in
`/keys` carries `label` and `generated_by`, the principal that generated or
imported the key; and `/admin/generate` takes an optional `label`, unique on
the node. Go's `GenerateKey` takes the label as a third argument, with no
two-argument form: pass `""` for none. TypeScript's `generateKey` and
Python's `generate_key` take it as an optional third argument. One call is
new: `PrepareGenerateKey`/`prepareGenerateKey`/`prepare_generate_key`
(`POST /admin/generate/prepare`, which creates nothing and returns a
`GeneratePreparation`). The error code `label_in_use` (HTTP 409;
`ErrCodeLabelInUse`, `ErrorCodes.LabelInUse`, `ERR_CODE_LABEL_IN_USE`) refuses
a label another aplane key on the node holds; it surfaces as the generic
signer API error with that code. A signer without the change reports none of the fields, which the
SDKs then read as empty, refuses a generation that gives a label with HTTP 400
as a request with an unknown field, and does not serve the new route.

`/status` carries `agent_changes` (`review` or `direct`), how a change an
agent files takes effect. It needs a signer with the aplane change that adds
the agent policy reads; a signer without it reports no `agent_changes`, which
the SDKs then read as empty.

The SDKs are for spender clients: transaction signing and account inventory
(`/status`, `/keys`, `/keytypes`). The signer's agent-only routes,
`GET /cosigners`, `GET /policy/context`, `GET /policy/default`,
`GET /policy/keys/{selector}` and `POST /assets/lookup`, are not part of the
SDKs: their one consumer is apagent, which ships from the aplane repository
and uses its `pkg/signerapi` directly. The calls that read them are removed,
with their types and without a replacement:
`ListCosigners`/`listCosigners`/`list_cosigners` (`CosignerReference`),
`GetPolicyContext`/`getPolicyContext`/`get_policy_context` (`PolicyContext`,
`PolicyNetwork`, `PolicyAsset`),
`GetDefaultPolicy`/`getDefaultPolicy`/`get_default_policy` and
`GetKeyPolicy`/`getKeyPolicy`/`get_key_policy` (`PolicyDocument`), and
`LookupAsset`/`lookupAsset`/`lookup_asset` (`AssetObservation`). So are the
error codes only those routes answer, `policy_snapshot_changed`,
`asset_in_set` and `rate_limited` (`ErrCodePolicySnapshotChanged`,
`ErrCodeAssetInSet` and `ErrCodeRateLimited` in Go, the matching
`ErrorCodes` members in TypeScript and `ERR_CODE_*` constants in Python): a
client never meets them, since the signer refuses it with HTTP 403 at those
routes first. `contracts/signerapi` holds only the spender contract and still
mirrors aplane's `test/contracts/signerapi` byte for byte; the agent routes'
fixtures and error codes are in aplane's `test/contracts/agentapi` and are not
copied here. That change left key generation, key deletion and the signer's
wire as they were.

Two breaking changes came to the signer after it:

- **A client deletes only the keys it created over the same connection.**
  `DeleteKey`/`deleteKey`/`delete_key` keep their form, but the signer now
  accepts only a key generated over the SSH connection that asks, while the key
  has no policy or source tokens of its own. A client object holds one
  connection, so one that generates and then deletes works as before. What no
  longer works is deleting a key from another client object, another process or
  after a reconnection, and deleting a generic LogicSig such as an HTLC that was
  made again or restored since, or whose store changed its passphrase. The
  operator deletes those, with `apadmin key delete`. Close the account out
  before deleting, and delete before closing the client. Two error codes come
  with it, each surfacing as the generic signer API error:
  - `key_delete_refused` (HTTP 403; `ErrCodeKeyDeleteRefused`,
    `ErrorCodes.KeyDeleteRefused`, `ERR_CODE_KEY_DELETE_REFUSED`): the key is
    not this client's to delete, and the message says why.
  - `deleted_archive_full` (HTTP 409; `ErrCodeDeletedArchiveFull`,
    `ErrorCodes.DeletedArchiveFull`, `ERR_CODE_DELETED_ARCHIVE_FULL`): the
    signer keeps the last part of its archive of deleted keys for the operator,
    who makes room with `apadmin archive prune`. The key is not deleted.

  An SDK from before this change reports both codes the same way, without the
  constants. A signer from before it deletes any key a client names and never
  sends them.
- **Recovering a rotating account's stage is the operator's alone.** The signer
  no longer serves `POST /admin/rotating/recover`; the operator runs
  `apadmin rotate recover` on the signer's machine. No SDK had a call for it.
  The wire types are removed, with no aliases: `RotatingRecoverRequest` and
  `RotatingRecoverResponse` in all three SDKs. `/status` still reports how the
  signer's search stands, and its types stay.

Bounded accounts that register keys need a signer with the aplane change that
adds the `bounded3` host contract (`HostContractBounded3` in Go,
`HOST_CONTRACT_BOUNDED3` in TypeScript and Python). A `bounded3` account's
`host.bounds.spend_effects` always include `keyreg`, and it has two optional
fee ceilings: `max_fee` caps every transaction but a key registration, and
`keyreg_max_fee` caps a key registration. Either, both or neither may be
present. An absent one is no ceiling, never `0`, which is a ceiling of zero.
The cosigned helpers check each cosigned target's planned fee against the
ceiling its transaction type takes before the cosigner is asked, and the
refusal names that ceiling (`... exceeds advertised keyreg_max_fee 2010000`).
A `bounded2` account still always has `max_fee`, which caps every transaction.
Its bounds without `max_fee`, or with `keyreg_max_fee`, are now refused before
any request as contradicting the contract, where the SDKs read a missing
`max_fee` as `0`. An SDK from before this change refuses a `bounded3`
account's cosigned transactions as an unknown contract; a signer from before
it has no `bounded3` account. The bounds types change with it, a breaking
change in all three SDKs: code that reads `max_fee` as a number must now
handle its absence.

- Go: `HostBoundsInfo.MaxFee` is `*uint64` (was `uint64`), and the new
  `HostBoundsInfo.KeyregMaxFee` is `*uint64`; both are `nil` when absent and
  omitted from JSON then (`omitempty`).
- TypeScript: `HostBoundsInfo.maxFee` is optional (`maxFee?: number`, was
  `maxFee: number`), and the new `keyregMaxFee?: number`; both are `undefined`
  when absent or `null`.
- Python: `HostBoundsInfo.max_fee` is `Optional[int]` (was `int`), and the new
  `keyreg_max_fee: Optional[int] = None`; both are `None` when absent or
  `null`.

Rotating accounts need a signer whose stage programs carry their stage
number, added in aplane PR #285. After its version byte, every stage program
now pushes its stage as 8 bytes and pops it again. That makes each program 11
bytes longer and changes every stage address, and no earlier stage program is
read. The SDKs refuse a signed rotating spend whose program does not open
this way, or names a stage other than the prepared stage, the stage that
signs. The refusal is the plain error of the other signed-group checks. It
comes after the signer has signed, and the group is not submitted. An older
signer's spends are all refused this way, so upgrade the signer first; an
older SDK accepts the new programs. The rotating key records of `/keys`
report the longer programs: XMSS 2,675 bytes with a worst opcode cost of
95,859, and WOTS+C 2,497 bytes and 15,723.

The rotating recovery status in `/status` may carry `lookup`
(`RotatingStageLookupStatus` in all three SDKs): the chain lookup a recovery
search began with, through the signer's Indexer. It needs the signer change
in aplane PR #286. A signer without it does not report the field, and the
SDKs then read none. TypeScript reads the lookup's `stage` and `round` as
reported numbers, rounded above 2^53, so a value the Indexer gave cannot make
`/status` unreadable. No SDK behaviour depends on the field.

Runtime floors follow the upstream Algorand SDKs, as of November 2026:

| SDK | Requires | Algorand SDK | Its own floor |
| --- | --- | --- | --- |
| TypeScript | Node.js 22 or newer | `algosdk` 3.9.0 or newer (peer dependency) | Node.js 22 |
| Python | Python 3.10 or newer | `py-algorand-sdk` 2.12.0 or newer | Python 3.10 |
| Go | Go 1.26 or newer | `go-algorand-sdk/v2` v2.14.0 | Go 1.25 |

The TypeScript SDK moved from Node.js 18 and `algosdk` 3.7.0 to these: `algosdk`
3.9.0 requires Node.js 22, and Node.js 18 and 20 are past end of life. On an
older Node.js, npm warns at install and the SDK is not tested. Python and Go
already matched the newest upstream release.

The one-call send (`SendPrepared`/`SendPayment` in Go, `sendPrepared`/
`sendPayment` in TypeScript, `send_prepared`/`send_payment` in Python) is new.
When upgrading to the release that adds it, know what it needs from the
signer and what changed for callers of the existing calls:

- Rotating sends need a signer that refuses a spend whose validity window is
  not current at signing with the `rotating_window_not_current` code (HTTP
  409), added in aplane PR #250 after APlane `v0.49.0`. The SDK rebuilds the
  rounds and prepares again only on that code. An older signer refuses with
  `bad_request`, and the send returns that refusal without retrying.
- Every 200 answer is read strictly, in all three SDKs: exactly one JSON
  value (one object in TypeScript and Python), so a `null` body, an empty or
  cut-off body, or anything after the value is an error, never an empty
  answer. A field left out or `null`, at any depth, reads as its zero value;
  a field of the wrong type or out of range makes the answer unreadable. A
  refusal is always a non-2xx answer: an `error` field in a 200 answer is an
  unknown field, and is ignored. A key generation answer without an address
  is refused, and a key deletion answer is read as the empty object `{}`. A
  `/keys` answer that spells an Algorand address non-canonically is refused
  whole. In TypeScript and Python an
  unreadable answer to a request that releases no signature is a plain
  `SignerError`, never a raw parse, type or attribute error, and in Python an
  unreadable `/status` no longer stops a sign request: the default approval
  wait is used. Each SDK's README says how its reader differs from the
  others'.
- The cosigned flow resolves the cosigner before asking for approval. A
  caller's `CosignerResolver`/`cosignerResolver`/`cosigner_resolver` is now
  called before the group is planned and before the user signer's base
  component, for every target that cannot take the listed-rekey path, so a
  resolver that fails leaves nothing signed. A rekey that may take the listed
  path is resolved after the base component, and only when it needs the
  cosigner. A resolver's own error is passed on as it is, never as an
  unknown outcome.
- A client created from a data directory (`FromEnv`, `fromEnv`, `from_env`)
  now finds a cosigned account's cosigner among the `role: cosigner`
  endpoints of its `endpoints.yaml` when no cosigner client or resolver is
  given, and opens SSH connections to them, closed with the client. Before,
  such a call failed with "cosigner client or resolver is required"; a client
  made any other way still does.
- `SimulationResult` gained a failure message: `FailureMessage` (Go),
  `failureMessage` (TypeScript), `failure_message` (Python). A simulation now
  fails unless the node returned exactly one group result, that result
  reports no failure, and it holds one transaction result per transaction
  simulated. Before, an answer with no group result read as a pass.
- `ResolveAuthAddress`/`resolveAuthAddress`/`resolve_auth_address` returns a
  rotating account itself as its auth address at every stage, with the stage
  address the chain reports in `ChainAuthAddress`/`chainAuthAddress`/
  `chain_auth_address`. Before, a rotating account that had rotated failed to
  resolve, since the signer does not list stage addresses. The prepare
  helpers also cap a rotating sender's validity window at 100 rounds.
- TypeScript and Python refuse, before any request is sent, an address that
  is not spelled canonically (another spelling that decodes to the same
  bytes, which the Go SDK's decoder already refused): a prepare helper's
  sender, receiver, close-to and rekey-to, a sign request's auth address, and
  an app call's account references and ABI account arguments. TypeScript's
  prepare helpers also refuse an address argument that is not a string.
- An approval-bearing request that is not posted, because its context had
  ended (Go), its signal was already aborted (TypeScript) or its body cannot
  be encoded as JSON (Python), is a plain error, and no `/sign/cancel` is
  sent for it.
- In Go, an error body's `code` is now kept only beside a message that is
  not blank, as TypeScript and Python keep it. In Python, a non-200 body that
  is JSON but not an object now carries no code, where it raised
  `AttributeError`.
- In Python, a `KeyboardInterrupt` while an approval-bearing request is
  pending now sends the best-effort `/sign/cancel` first, as a timeout does,
  and still propagates. It carries the request's ID as `aplane_request_id`;
  during a send it may also carry the prepared rotating group as
  `aplane_rotating`, or the signed group as `aplane_signed_group` and
  `aplane_tx_ids`.
- In TypeScript, an SSH identity file that cannot be parsed, holds no private
  key or needs a passphrase fails at once with a `SignerError`, instead of
  hanging.

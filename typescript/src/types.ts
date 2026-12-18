// SPDX-License-Identifier: MIT
// Copyright (C) 2026 APlane Project LLC

import type { Transaction, modelsv2 } from "algosdk";
import { SignerError } from "./errors.js";

// Signing choreography labels name a frozen client flow. Clients route on
// signing_flow and must fail fast on labels they do not implement; an empty
// signing_flow means the ordinary /sign path.

/**
 * Cosigned account choreography: a target may be a spend or a rekey, and each
 * base component names the path the signer classified; whether that path needs
 * a cosigner component comes from the account's host.cosigner.required_on.
 */
export const SIGNING_FLOW_COSIGNED2 = "cosigned2";

/** A bounded host's contract: it has bounds, and so a fee ceiling. */
export const HOST_CONTRACT_BOUNDED2 = "bounded2";
/** A plain host's contract: it has no bounds. */
export const HOST_CONTRACT_PLAIN1 = "plain1";
/**
 * Rotating account choreography (/sign/rotating/prepare then
 * /sign/rotating/sign), in which the signer rekeys the account to a fresh
 * stage on every spend. sendPrepared runs it; prepareRotating and
 * signPreparedRotating are its steps.
 */
export const SIGNING_FLOW_ROTATING1 = "rotating1";

export const KEY_TYPE_WITNESS_FALCON1024 = "aplane.witness-falcon1024.v1";
export const KEY_TYPE_WITNESS_ED25519 = "aplane.witness-ed25519.v1";
export const PQ_SCHEME_FALCON1024 = "f1";

export const AUTHORIZATION_KIND_ED25519 = "ed25519";
export const AUTHORIZATION_KIND_NATIVE_PQ = "native_pq";
export const AUTHORIZATION_KIND_LOGIC_SIG = "logic_sig";

/**
 * Account authorization envelope reported by the signer. Absent when the
 * signer does not report it, or when the key is not a spending account
 * (witness keys). Never infer Ed25519 from an absent value.
 */
export type AuthorizationKind =
  | typeof AUTHORIZATION_KIND_ED25519
  | typeof AUTHORIZATION_KIND_NATIVE_PQ
  | typeof AUTHORIZATION_KIND_LOGIC_SIG;

export interface LogicSigResourceUsage {
  programBytes: number;
  argumentBytes: number;
  maxOpcodeCost: number;
}

/** Validate one selected-path LogicSig resource declaration. */
export function validateLogicSigResources(
  resources: LogicSigResourceUsage | undefined,
  label: string,
): void {
  if (!resources ||
      !Number.isInteger(resources.programBytes) || resources.programBytes <= 0 || resources.programBytes > 16000 ||
      !Number.isInteger(resources.argumentBytes) || resources.argumentBytes < 0 ||
      !Number.isInteger(resources.maxOpcodeCost) || resources.maxOpcodeCost <= 0 || resources.maxOpcodeCost > 320000) {
    throw new SignerError(`${label} LogicSig resources are invalid`);
  }
}

/** Validate and project one selected-path LogicSig resource declaration to the wire. */
export function wireLogicSigResources(
  resources: LogicSigResourceUsage | undefined,
  label = "lsigResources",
): SignRequest["lsig_resources"] {
  if (!resources) return undefined;
  validateLogicSigResources(resources, label);
  return {
    program_bytes: resources.programBytes,
    argument_bytes: resources.argumentBytes,
    max_opcode_cost: resources.maxOpcodeCost,
  };
}

export interface LogicSigResourceProfile {
  default?: LogicSigResourceUsage;
  spend?: LogicSigResourceUsage;
  spendingRekey?: LogicSigResourceUsage;
  /** A rekey on an account with a rekey-to list takes this path. */
  listedRekey?: LogicSigResourceUsage;
}

/**
 * Runtime argument specification for a generic LogicSig.
 * Position in the array corresponds to the TEAL arg index.
 */
export interface RuntimeArg {
  /** Internal name for the argument (e.g., "preimage") */
  name: string;
  /** Argument type: "bytes", "string", or "uint64" */
  type: string;
  /** Help text describing the argument */
  description: string;
  /** Human-readable label for UI display */
  label?: string;
  /** If true, must be provided at signing time */
  required?: boolean;
  /** Expected byte length (0 = variable) */
  byteLength?: number;
  /** Maximum encoded size accepted by the signer (0 = unspecified) */
  maxSize?: number;
}

/**
 * Key-file-owned signing argument metadata returned from /keys.
 */
export type SigningArg = RuntimeArg;

export interface HostSignatureArgLayout {
  count: number;
  maxSizes: number[];
}

export interface HostDerivedArgInfo {
  name: string;
  kind: string;
  parameter: string;
  maxSize: number;
}

export interface HostArgumentPathMask {
  spend: string;
  spendingRekey: string;
  listedRekey: string;
}

/** A host account's rekey-to list. The entries are never published. */
export interface HostRekeyListInfo {
  contract: string;
  depth: number;
  rootHex?: string;
}

export interface HostArgumentSlotInfo {
  index: number;
  name: string;
  source: string;
  maxSize: number;
  paths: HostArgumentPathMask;
}

export interface HostCosignerInfo {
  contract: string;
  componentKeyType: string;
  publicKeyHex?: string;
  componentKeyId?: string;
  signatureMaxSize: number;
  requiredOn: string[];
}

/** What a bounded host's program enforces on a spend. A plain host has none. */
export interface HostBoundsInfo {
  spendEffects: string[];
  /** The fee ceiling. Zero is a ceiling of zero, not an absent one. */
  maxFee: number;
  layer3Policy: string;
}

/** A host account's signing contract. */
export interface HostInfo {
  contract: string;
  baseSignatureArgLayout: HostSignatureArgLayout;
  /** "refused" or "spending_key" */
  rekey: string;
  /** With rekey "refused": "only these", a rekey may go only to a listed address. */
  rekeyList?: HostRekeyListInfo;
  cosigner?: HostCosignerInfo;
  runtimeArgs: RuntimeArg[];
  derivedArgs: HostDerivedArgInfo[];
  argumentLayout: HostArgumentSlotInfo[];
  /** Present on a bounded host; absent on a plain host, which has no fee ceiling. */
  bounds?: HostBoundsInfo;
}

/**
 * Information about a signing key from the signer.
 */
export interface KeyInfo {
  /** Algorand address */
  address: string;
  /** Public key in hex format */
  publicKeyHex: string;
  /** Key type (e.g., "native.ed25519", "aplane.falcon1024.v1", "aplane.htlc.v1") */
  keyType: string;
  /**
   * Account authorization envelope for this key instance. Absent when the
   * signer does not report it, or for witness keys, which are not spending
   * accounts. Never infer Ed25519 from an absent value.
   */
  authorizationKind?: AuthorizationKind;
  /** Signing choreography label (e.g. "cosigned2"); empty/absent = plain /sign path */
  signingFlow?: string;
  /** Cosigner component key type for signing flow "cosigned2" */
  cosignerComponentKeyType?: string;
  /** Independent LogicSig resources by authorization path. */
  logicSigResources?: LogicSigResourceProfile;
  /** True if this is a generic LogicSig (no cryptographic signature needed) */
  isGenericLsig: boolean;
  /** True when this is a witness key, not a spending account */
  isWitnessKey?: boolean;
  /** Transaction-authorization capability and instance metadata */
  host?: HostInfo;
  /** Key-file-owned signing arguments for LogicSigs */
  signingArgs?: SigningArg[];
  /** Non-secret key parameters such as cosigned-account cosigner_public_key */
  parameters?: Record<string, string>;
  /** Template provenance status, when the signer reports one */
  templateProvenanceStatus?: string;
  /** Human-readable template provenance note */
  templateProvenanceNote?: string;
  /**
   * The value this aplane key recorded when it was created: whether it may be
   * the signing authority an account is rekeyed to, its own account included.
   * A rekey to it when it is false is refused with
   * `ErrorCodes.RekeyTargetNotValid`. False when the signer does not report it.
   */
  validRekeyTarget?: boolean;
  /**
   * The label the key was given at generation, absent when it has none. A
   * label locates a key; only its address identifies it.
   */
  label?: string;
  /**
   * The principal ID that generated or imported the key, such as
   * "agent:SHA256:...", "client:SHA256:..." or "system:product-admin".
   * Absent for a key written before keys recorded it.
   */
  generatedBy?: string;
}

/**
 * Non-routing client configuration from config.yaml.
 */
export interface ClientConfig {
  network: string;
  networksAllowed: string[];
  theme: string;
}

/**
 * One signer or cosigner connection profile from endpoints.yaml. The client's
 * SSH key (identityFile) is its credential; there is no token.
 */
export interface ClientEndpointConfig {
  role: "signer" | "cosigner";
  url: string;
  identityFile: string;
  knownHostsPath: string;
}

/** Normalized client-local endpoint registry. */
export interface ClientEndpointRegistry {
  schemaVersion: 2;
  /** At most one endpoint has role "signer": the one used when no alias is named. */
  endpoints: Record<string, ClientEndpointConfig>;
}

/**
 * Options every SignerClient takes, however it is created.
 */
export interface SignerClientOptions {
  /**
   * Ceiling, in microAlgos, on the total fee the signer may add to a request.
   * Every sign, plan and simulate call through the client fails and returns
   * nothing when the signer's fee raises across the request's positions add
   * up to more than this. On a sign or simulate call the signer has already
   * answered by then; its signature is discarded. Each request is held to the
   * ceiling in force when it started. Zero means the signer may not raise
   * any fee. There is no default: unset accepts a reported raise of any size.
   */
  maxFeeIncrease?: number | bigint;
}

/**
 * Options for SignerClient.connectSsh()
 */
export interface ConnectSshOptions extends SignerClientOptions {
  /**
   * SSH port on remote (default: 1127). There is no REST port option, remote
   * or local: the client opens no local port, and the signer's SSH server
   * forwards every channel to its own REST listener.
   */
  sshPort?: number;
  /** Optional explicit shorter request timeout in milliseconds */
  timeout?: number;
  /** TCP connection and SSH authentication timeout in milliseconds (default: 60000) */
  sshSetupTimeout?: number;
  /** Optional cancellation signal for TCP connection and SSH authentication */
  signal?: AbortSignal;
  /** Path to known_hosts file for SSH host key verification (required) */
  knownHostsPath?: string;
  /** If true, automatically trust and save unknown host keys (TOFU). Default: false */
  trustOnFirstUse?: boolean;
}

/**
 * Options for SignerClient.fromEnv()
 */
export interface FromEnvOptions extends SignerClientOptions {
  /** Override default data directory */
  dataDir?: string;
  /** Endpoint alias (default: the registry's signer endpoint) */
  endpoint?: string;
  /** Optional explicit shorter request timeout in milliseconds */
  timeout?: number;
  /** TCP connection and SSH authentication timeout in milliseconds (default: 60000) */
  sshSetupTimeout?: number;
  /** Optional cancellation signal for TCP connection and SSH authentication */
  signal?: AbortSignal;
  /** If true, explicitly trust and save an unknown SSH host key */
  trustOnFirstUse?: boolean;
}

/**
 * Options for high-level signing helpers.
 */
export interface SignOptions {
  /**
   * Optional caller-owned /sign request ID. Use the same ID with
   * cancelSignRequest() to cancel a pending approval from another task.
   */
  requestId?: string;
  /**
   * Optional caller cancellation signal. Aborting the signal aborts the
   * in-flight /sign request and sends a best-effort /sign/cancel.
   */
  signal?: AbortSignal;
}

/**
 * Alternate UI input mode for a creation parameter.
 */
export interface InputModeInfo {
  /** Mode name, such as "text" or "sha256" */
  name: string;
  /** Human-readable label */
  label?: string;
  /** Transform applied by this mode, such as "sha256" */
  transform?: string;
  /** Expected byte length after transform */
  byteLength?: number;
  /** Input type accepted by this mode */
  inputType?: string;
}

/**
 * Parameter specification for key generation.
 */
export interface CreationParam {
  /** Parameter name */
  name: string;
  /** Human-readable label */
  label: string;
  /** Help text */
  description?: string;
  /** Parameter type: "address", "address[]", "uint64", "string", "bytes" */
  paramType?: string;
  /** If true, must be provided */
  required?: boolean;
  /** Maximum string/byte length */
  maxLength?: number;
  /** Alternate UI input modes for this parameter */
  inputModes?: InputModeInfo[];
  /** Minimum number of items for list parameters */
  minItems?: number;
  /** Maximum number of items for list parameters */
  maxItems?: number;
  /** Minimum numeric value, for display: above 2^53 it is rounded */
  min?: number;
  /** Maximum numeric value, for display: above 2^53 it is rounded */
  max?: number;
  /** Example value */
  example?: string;
  /** Placeholder text for UI */
  placeholder?: string;
  /** Default value */
  default?: string;
  /** Select options for parameters such as cosigner references */
  options?: string[];
}

/**
 * Information about an available key type.
 */
export interface KeyTypeInfo {
  /** Key type identifier (e.g., "native.ed25519", "aplane.falcon1024.v1") */
  keyType: string;
  /** Key family (e.g., "native.ed25519", "falcon") */
  family: string;
  /** Human-readable display name */
  displayName?: string;
  /** Description of the key type */
  description?: string;
  /** Consensus authorization envelope produced by this key type. */
  authorizationKind?: AuthorizationKind;
  /** Number of words in the mnemonic */
  mnemonicWordCount?: number;
  /** Whether mnemonic import is supported for this key type */
  mnemonicImport?: boolean;
  /** Mnemonic scheme name */
  mnemonicScheme?: string;
  /** Signing choreography label (e.g. "cosigned2"); empty/absent = plain /sign path */
  signingFlow?: string;
  /**
   * The cosigner key types an account of this type can take: one for a fixed
   * bounded type, every supported one for a per-key-contract type. Each
   * account names its own on /keys (KeyInfo.cosignerComponentKeyType).
   */
  cosignerComponentKeyTypes?: string[];
  /** Each account selects its own contract; route by /keys, not this type */
  perKeyContract?: boolean;
  /**
   * The boundary file grammar a per-key type's requests take ("aplane.boundary.v1");
   * absent for one that takes none, such as a plain host.
   */
  boundarySchema?: string;
  /** Definition-level transaction-authorization capability */
  host?: HostInfo;
  /**
   * The type's declaration of whether an aplane key of this type may be the
   * signing authority an account is rekeyed to, its own account included.
   * False when the signer does not report it.
   */
  validRekeyTarget?: boolean;
  /** Creation parameters */
  creationParams?: CreationParam[];
  /** Runtime arguments for generic LogicSigs */
  runtimeArgs?: RuntimeArg[];
}

/**
 * Response from the /status endpoint.
 */
export interface StatusResponse {
  /** Signer node role, such as "signer" or "cosigner", when reported */
  nodeRole?: string;
  /** The caller's role, the role its SSH key is enrolled in: "client" or "agent" */
  role?: string;
  /**
   * How a change an enrolled agent files takes effect on this node: "review"
   * (the operator approves each) or "direct", when reported
   */
  agentChanges?: string;
  /** Signer build version, when reported */
  buildVersion?: string;
  /** Current lock state: "locked", "unlocked", or "unknown" */
  state: string;
  /** True when the signer is locked */
  signerLocked: boolean;
  /** Number of currently loaded keys */
  keyCount: number;
  /** Process-local keyset revision for refresh decisions */
  keysetRevision: number;
  /** Effective manual approval wait in seconds, when provided */
  approvalWaitSeconds?: number;
  /** Persistent signer health warnings intended for operator display */
  warnings?: string[];
  /** Informational status lines that need no action, such as a rotating account's release still in flight */
  notes?: string[];
  /** Each rotating account's view from the signer's last background pass, when reported */
  rotating?: RotatingAccountStatus[];
}

/**
 * One rotating account's view from the signer's last background pass
 * (/status `rotating[]`). Wire shape only: classification is "stage",
 * "held_key", "unknown" or "unobserved".
 */
export interface RotatingAccountStatus {
  account: string;
  authorizer?: string;
  round?: number;
  classification: string;
  stage?: number;
  cached_entries: number;
  preparation: "locating" | "preparing_successor" | "ready" | "unresolved";
  recovery?: RotatingRecoveryStatus;
}

/**
 * A rotating account's stage recovery: the active grant, why the last one
 * stopped, and the per-unlock automatic allowance. Wire shape only;
 * recovery is an operator action.
 */
export interface RotatingRecoveryStatus {
  active: boolean;
  kind?: string;
  grant_id?: number;
  stages_charged?: number;
  max_stages?: number;
  active_seconds?: number;
  hint?: number;
  found_stage?: number;
  stopped?: string;
  stopped_kind?: string;
  stopped_grant_id?: number;
  stopped_stage?: number;
  allowance_spent: number;
  allowance_max: number;
  suppressed_authorizer?: string;
  /**
   * The chain lookup the search began with, if one ran: the active grant's
   * while active, else the last stopped grant's.
   */
  lookup?: RotatingStageLookupStatus;
}

/**
 * The chain lookup a recovery search began with: the stage the account's
 * last confirmed rekey read, through the signer's Indexer, and whether the
 * address derived for it was the authorizer. It records what the search
 * tried first, never a stage the signer accepted on the Indexer's word.
 * Wire shape only.
 */
export interface RotatingStageLookupStatus {
  /**
   * "candidate", "unavailable", "no_outgoing_rekey", "not_current",
   * "not_a_stage_program" or "wrong_network".
   */
  outcome: string;
  /**
   * The candidate, when outcome is "candidate". It and round come from the
   * signer's Indexer and are only reported, so a value above 2^53 is read
   * rounded, as JSON.parse gives it, rather than making /status unreadable.
   */
  stage?: number;
  /**
   * "matched", "missed" or "already_cached" when outcome is "candidate", and
   * empty when the probe was cut short.
   */
  probe?: string;
  /** The spend that was read, when one was. */
  tx_id?: string;
  round?: number;
}

/**
 * Request payload for POST /admin/rotating/recover: start ("start", with an
 * optional stage hint, window, stage budget and timeout) or cancel
 * ("cancel") a bounded search for a rotating account's live stage. Wire
 * shape only.
 */
export interface RotatingRecoverRequest {
  account: string;
  action: string;
  stage?: number;
  window?: number;
  max_stages?: number;
  timeout_seconds?: number;
}

/** Response payload for POST /admin/rotating/recover. */
export interface RotatingRecoverResponse {
  account: string;
  action: string;
  grant_id?: number;
  recovery: RotatingRecoveryStatus;
}

/**
 * Request payload for /sign/rotating/prepare: one unsigned, ungrouped,
 * TX-prefixed transaction from a rotating account. prepareRotating sends it.
 */
export interface RotatingPrepareRequest {
  request_id?: string;
  account: string;
  txn_bytes_hex: string;
}

/**
 * Mutation report as it appears on the wire (snake_case). The rotating
 * payloads are raw wire shapes; prepareRotating normalizes the report to the
 * camelCase MutationReport, as ordinary signing does.
 */
export interface WireMutationReport {
  dummies_added?: number;
  group_id_changed?: boolean;
  fees_modified?: number[];
  total_fees_delta?: number;
  original_count?: number;
  final_count?: number;
  passthrough_count?: number;
  foreign_count?: number;
  reason?: string;
}

/** The exact unsigned group the signer will sign. */
export interface RotatingPrepareResponse {
  account: string;
  stage: number;
  target: number;
  rekey_to: string;
  transactions: string[];
  mutations?: WireMutationReport;
}

/**
 * Request payload for /sign/rotating/sign. `app_call_info` is optional
 * app-call metadata for the approval prompt, as on /sign; the signer checks
 * it against the spend's bytes when rendering the prompt and does not sign it.
 */
export interface RotatingSignRequest {
  request_id?: string;
  account: string;
  transactions: string[];
  app_call_info?: AppCallInfo;
  batch?: SignBatch;
}

/** Response payload for /sign/rotating/sign. */
export interface RotatingSignResponse {
  signed: string[];
  stage: number;
  target: number;
  txid: string;
  group_id: string;
}

/**
 * Result of key generation.
 */
export interface GenerateResult {
  /** Algorand address of the generated key */
  address: string;
  /** Public key in hex format, when returned */
  publicKeyHex?: string;
  /** Type of key generated */
  keyType: string;
  /** True when generated key is a witness key */
  isWitnessKey?: boolean;
  /** Creation parameters used */
  parameters?: Record<string, string>;
  /**
   * The signer's advice about the account it created, such as a deprecated
   * key type or spends with no bounds or cosigner. The account exists either
   * way.
   */
  warnings?: string[];
}

/**
 * Result of preparing a key generation: the account a generation with the
 * same arguments would create, resolved and checked as the generation is,
 * with nothing created. It has no address, which depends on a spending key
 * that does not exist yet, and it grants nothing: the generation repeats
 * every check.
 */
export interface GeneratePreparation {
  /** Type of key the generation would create */
  keyType: string;
  /**
   * The normalized creation parameters, with a cosigner named by its Witness
   * Key ID resolved to the reference's public key
   */
  parameters?: Record<string, string>;
  /**
   * The account's host contract, absent for a key type without one. Its
   * cosigner's componentKeyId is the Witness Key ID; fields set only from the
   * final program, such as the cosigner's publicKeyHex, are absent.
   */
  host?: HostInfo;
  /** The signer's advice about the account, as GenerateResult carries it */
  warnings?: string[];
}

/**
 * A cosigner reference the operator imported: a name for a cosigner's witness
 * key. A generation names a cosigner by its componentKeyId, the Witness Key
 * ID, in the "cosigner" parameter; an agent's generation must.
 */
export interface CosignerReference {
  name: string;
  componentKeyType: string;
  /** The Witness Key ID, as HostCosignerInfo carries it for an account that embeds the key */
  componentKeyId: string;
}

/**
 * The context the node evaluates policy in (GET /policy/context), and the
 * digests a change names as the base it was written against. The three
 * digests are read together.
 */
export interface PolicyContext {
  nodeRole: string;
  rulesVersion: number;
  networks: PolicyNetwork[];
  /** The node's effective ASA set, built in and added by the operator */
  assets: PolicyAsset[];
  contextSha256: string;
  policySetSha256: string;
  /** The node's policy snapshot, which getDefaultPolicy and getKeyPolicy take to pin a read */
  snapshotSha256: string;
}

/** One network token the node maps to a chain. */
export interface PolicyNetwork {
  network: string;
  /** The chain's genesis hash, base64 */
  genesisHash: string;
}

/** One entry of the node's ASA set. */
export interface PolicyAsset {
  /** The token that names the asset's chain on this node now, absent when no token does */
  network?: string;
  genesisHash: string;
  assetId: number;
  name: string;
  unitName: string;
  decimals: number;
  /** "builtin" or "operator" */
  origin: string;
}

/**
 * The aplane.policy.v1 document that governs (GET /policy/default and
 * GET /policy/keys/{selector}), exactly as stored.
 */
export interface PolicyDocument {
  /** The key read, or "default" for the node default */
  selector: string;
  /** "own" when the key has a document of its own, or "default" when the node default governs it */
  source: string;
  /** The document's exact text, unparsed */
  document: string;
  /** SHA-256 of the document, hex */
  sha256: string;
  /** The node's policy snapshot the document was read at */
  snapshotSha256: string;
}

/**
 * What the node's own algod reports for an asset (POST /assets/lookup). The
 * node keeps nothing and never takes one back from a caller: adding the
 * asset reads it again.
 */
export interface AssetObservation {
  network: string;
  genesisHash: string;
  assetId: number;
  name: string;
  unitName: string;
  decimals: number;
  /**
   * The asset's total supply in base units, a decimal string: totals reach
   * 2^64-1, past what a number keeps exactly. `BigInt(total)` reads it.
   */
  total: string;
  defaultFrozen: boolean;
  url?: string;
  creator: string;
  manager?: string;
  reserve?: string;
  freeze?: string;
  clawback?: string;
}

/**
 * Response from the /keytypes endpoint.
 */
export interface KeyTypesResponse {
  /** Array of key type information */
  key_types: KeyTypeInfo[];
}

/**
 * Response from the /plan endpoint.
 */
export interface PlanGroupResponse {
  /** TX-prefixed hex-encoded unsigned transactions */
  transactions?: string[];
  /** Modifications made by server */
  mutations?: MutationReport;
}

/**
 * Sign cancellation lifecycle state returned by /sign/cancel.
 */
export type SignCancelState = "canceled" | "not_found";

/**
 * Request payload for /sign/cancel.
 */
export interface CancelSignRequest {
  request_id: string;
}

/**
 * Response from the /sign/cancel endpoint.
 */
export interface CancelSignResponse {
  state?: SignCancelState;
}

export type ComponentTargetKind = "cosigner" | "base";

export interface ComponentRequest {
  request_id?: string;
  group_bytes_hex: string[];
  targets: ComponentTarget[];
  contextual_positions?: ComponentContextPosition[];
  dummy_positions?: ComponentDummyPosition[];
  batch?: SignBatch;
}

export interface ComponentTarget {
  target_index: number;
  kind: ComponentTargetKind;
  auth_address?: string;
  component_key?: string;
  lsig_args?: Record<string, string>;
  app_call_info?: AppCallInfo;
}

/** Base component paths: the path the signer classified a target on. */
export const COMPONENT_PATH_SPEND = "spend";
export const COMPONENT_PATH_SPENDING_REKEY = "spending_rekey";
export const COMPONENT_PATH_LISTED_REKEY = "listed_rekey";
export type ComponentPath =
  | typeof COMPONENT_PATH_SPEND
  | typeof COMPONENT_PATH_SPENDING_REKEY
  | typeof COMPONENT_PATH_LISTED_REKEY;

export interface Component {
  target_index: number;
  kind: ComponentTargetKind;
  signature?: string;
  signature_scheme: string;
  auth_address?: string;
  base_signatures?: string[];
  runtime_args?: Record<string, string>;
  assembly_receipt?: string;
  /**
   * The path the signer classified a base target on. Whether it takes a
   * cosigner component comes from host.cosigner.required_on; it routes the
   * request only, since assembly classifies again.
   */
  path?: ComponentPath;
  /**
   * On a base component, what the signer planned for the target in the frozen
   * group: the resources a client gives the target when it signs the group's
   * other positions through /sign. A transaction after its account's first in
   * the group plans less than its path, since the first carries the
   * cosigner's signature.
   */
  lsig_resources?: { program_bytes: number; argument_bytes: number; max_opcode_cost: number };
}

/** Whether a base component's path takes a cosigner component under requiredOn. */
export function componentNeedsCosignerFor(
  component: Component,
  requiredOn: readonly string[],
): boolean {
  return component.path !== undefined && requiredOn.includes(component.path);
}

export interface ComponentResponse {
  request_id: string;
  components: Component[];
}

export interface AssemblyTarget {
  target_index: number;
  auth_address: string;
  base_signatures?: string[];
  runtime_args?: Record<string, string>;
  assembly_receipt?: string;
  base_source_request_id?: string;
  /**
   * Required on every bounded-cosigner target except a listed rekey, which
   * takes none.
   */
  cosigner_signature?: string;
  cosigner_source_request_id?: string;
}

export interface AssemblyRequest {
  request_id?: string;
  group_bytes_hex: string[];
  targets?: AssemblyTarget[];
  passthrough?: CosignedPassthroughItem[];
}

export interface AssemblyResponse {
  request_id: string;
  signed_group: string[];
}

/**
 * Already-signed group position preserved during cosigned assembly.
 */
export interface CosignedPassthroughItem {
  target_index: number;
  signed_txn_hex: string;
  /** Local-only authorization declaration used when another slot is signed. */
  authorization?: CosignedPassthroughAuthorization;
}

/** Authorization shape used to budget a cosigned passthrough slot. */
export interface CosignedPassthroughAuthorization {
  /** Omit both fields to explicitly declare ordinary Ed25519 authorization. */
  logicSigResources?: LogicSigResourceUsage;
  pqScheme?: string;
}

/** Authorization-budget context for a non-target original position. */
export interface ComponentContextPosition {
  target_index: number;
  /**
   * Set for one of the signer's own accounts: the signer sizes the position
   * from its records and takes no hint. Unset for another party's position.
   */
  auth_address?: string;
  /** What a bounded account needs to be classified; only with auth_address. */
  lsig_args?: SignRequest["lsig_args"];
  lsig_resources?: SignRequest["lsig_resources"];
  pq_scheme?: string;
  app_call_info?: AppCallInfo;
}

/** One signer-added canonical dummy position in the frozen suffix. */
export interface ComponentDummyPosition {
  target_index: number;
}

/**
 * LogicSig runtime arguments for a single address.
 * Maps argument name to its value as Uint8Array.
 */
export type LsigArgs = Record<string, Uint8Array>;

/**
 * LogicSig runtime arguments for multiple addresses.
 * Maps address to its argument map.
 */
export type LsigArgsMap = Record<string, LsigArgs>;

/**
 * Internal sign request structure sent to the server.
 */
export interface SignRequest {
  /** Auth address (which key to use for signing) */
  auth_address?: string;
  /** Transaction bytes (TX + msgpack) as hex */
  txn_bytes_hex?: string;
  /** Runtime args for generic LogicSigs (name -> hex value) */
  lsig_args?: Record<string, string>;
  /** Optional app-call metadata for approval rendering */
  app_call_info?: AppCallInfo;
  /** Pre-signed transaction hex (for passthrough) */
  signed_txn_hex?: string;
  /** Selected-path LogicSig resource hint for foreign or passthrough transactions */
  lsig_resources?: {
    program_bytes: number;
    argument_bytes: number;
    max_opcode_cost: number;
  };
  /** Native-PQ scheme hint for foreign transactions (currently "f1") */
  pq_scheme?: string;
}

/**
 * Request payload for /sign.
 */
export interface GroupSignRequest {
  /** Optional caller-owned request ID for cancellation. Generated when omitted. */
  request_id?: string;
  /** Transaction slots to sign or pass through. */
  requests: SignRequest[];
  /** Optional approval label: this request's place among several sent one at a time. */
  batch?: SignBatch;
}

export type SignRequestMode = "sign" | "passthrough" | "foreign";

/** The mutually exclusive mode a /sign or /plan entry selects. */
export function signRequestMode(request: SignRequest): SignRequestMode {
  const hasPassthrough = Boolean(request.signed_txn_hex);
  const hasTxnBytes = Boolean(request.txn_bytes_hex);
  const hasAuthAddress = Boolean(request.auth_address);
  if (hasPassthrough && (hasTxnBytes || hasAuthAddress)) {
    throw new SignerError(
      "cannot specify both sign fields (auth_address/txn_bytes_hex) and passthrough field (signed_txn_hex)",
    );
  }
  if (hasPassthrough) return "passthrough";
  if (hasTxnBytes && hasAuthAddress) return "sign";
  if (hasTxnBytes) return "foreign";
  if (hasAuthAddress) {
    throw new SignerError("txn_bytes_hex is required for sign mode");
  }
  throw new SignerError(
    "must specify either sign fields (auth_address + txn_bytes_hex), foreign fields (txn_bytes_hex), or passthrough field (signed_txn_hex)",
  );
}

/** Validate raw /sign entries with the same mode and resource rules as apsigner. */
export function validateSignRequests(requests: SignRequest[]): void {
  if (requests.length === 0) {
    throw new SignerError("requests must not be empty");
  }
  let signCount = 0;
  let passthroughCount = 0;
  let foreignCount = 0;
  requests.forEach((request, index) => {
    try {
      const mode = signRequestMode(request);
      if (request.pq_scheme && mode !== "foreign") {
        throw new SignerError("pq_scheme is allowed only for foreign transactions");
      }
      if (request.pq_scheme && request.pq_scheme !== PQ_SCHEME_FALCON1024) {
        throw new SignerError(
          `unsupported pq_scheme ${JSON.stringify(request.pq_scheme)}`,
        );
      }
      if (request.lsig_resources && mode !== "foreign" && mode !== "passthrough") {
        throw new SignerError(
          "lsig_resources is allowed only for foreign or passthrough transactions",
        );
      }
      if (request.pq_scheme && request.lsig_resources) {
        throw new SignerError(
          "foreign transaction cannot specify both pq_scheme and lsig_resources",
        );
      }
      if (request.lsig_resources) {
        validateLogicSigResources({
          programBytes: request.lsig_resources.program_bytes,
          argumentBytes: request.lsig_resources.argument_bytes,
          maxOpcodeCost: request.lsig_resources.max_opcode_cost,
        }, "lsig_resources");
      }
      if (mode === "sign") signCount++;
      else if (mode === "passthrough") passthroughCount++;
      else foreignCount++;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new SignerError(`transaction ${index + 1}: ${message}`);
    }
  });
  if (passthroughCount > 0 && foreignCount > 0) {
    throw new SignerError(
      "cannot mix passthrough and foreign transactions in one request",
    );
  }
  if (signCount === 0 && foreignCount > 0) {
    throw new SignerError(
      "no signable transactions: all entries are foreign. Build and submit this group locally instead of using apsigner",
    );
  }
}

/**
 * Optional app-call metadata for approval rendering.
 */
export interface AppCallInfo {
  /** "raw" or "abi" */
  mode?: string;
  /** ABI method signature when available */
  method?: string;
}

/**
 * Optional approval label: a request is one of several the caller sends one
 * at a time, each for its own approval, the `position`-th of `count`, with
 * `1 <= position <= count <= 100000`. The signer cannot check it, shows it as
 * the client's, and it decides nothing.
 */
export interface SignBatch {
  position: number;
  count: number;
}

/**
 * SDK-side preflight information collected during intent preparation.
 */
export interface PreparedCheck {
  /** Stable check name. */
  name: string;
  /** Check status, such as "ok", "warning", or "error". */
  status?: string;
  /** Human-readable check detail. */
  message?: string;
  /** Optional structured check data. */
  data?: Record<string, unknown>;
}

/**
 * One prepared transaction slot before apsigner planning/signing.
 */
export interface PreparedTransaction {
  /** Unsigned algosdk transaction for sign or foreign mode. */
  transaction?: Transaction | null;
  /** Effective signer address. Empty/null means foreign context. */
  authAddress?: string | null;
  /** Optional LogicSig runtime arguments. */
  lsigArgs?: LsigArgs;
  /** Optional selected-path LogicSig resources for foreign planning. */
  lsigResources?: LogicSigResourceUsage;
  /** Optional native-PQ scheme hint for foreign planning. */
  pqScheme?: string;
  /** Optional app-call approval metadata. */
  appCallInfo?: AppCallInfo;
  /**
   * A signed transaction for passthrough mode: one canonical msgpack-encoded
   * signed transaction, the bytes algosdk's signers return, sent to the
   * signer as it is. Unset or empty, the slot is not pre-signed.
   */
  signedTransaction?: Uint8Array;
  /** SDK-side preflight checks for this slot. */
  checks?: PreparedCheck[];
}

/**
 * Ordered group of prepared transaction slots.
 */
export interface PreparedGroup {
  transactions: PreparedTransaction[];
  checks?: PreparedCheck[];
}

/**
 * Payment transaction intent accepted by preparePayment().
 */
export interface PaymentPrepParams {
  sender: string;
  receiver: string;
  /** Amount to pay, in microAlgos. A whole number: a safe integer or a bigint. */
  amount: number | bigint;
  note?: Uint8Array;
  /** Flat fee for the transaction, in microAlgos. Unset keeps the suggested fee. */
  fee?: number;
}

/**
 * ASA transfer transaction intent accepted by prepareAsaTransfer().
 */
export interface AsaTransferPrepParams {
  sender: string;
  receiver: string;
  assetId: number | bigint;
  /**
   * Amount to transfer, in the asset's base units (not adjusted for its
   * decimals). A whole number: a safe integer or a bigint.
   */
  amount: number | bigint;
  note?: Uint8Array;
  /** Flat fee for the transaction, in microAlgos. Unset keeps the suggested fee. */
  fee?: number;
}

/**
 * ASA opt-in transaction intent accepted by prepareAsaOptIn().
 */
export interface AsaOptInPrepParams {
  sender: string;
  assetId: number | bigint;
  note?: Uint8Array;
  fee?: number;
}

/**
 * ASA opt-out transaction intent accepted by prepareAsaOptOut().
 */
export interface AsaOptOutPrepParams {
  sender: string;
  assetId: number | bigint;
  closeTo: string;
  note?: Uint8Array;
  fee?: number;
}

/**
 * Account close transaction intent accepted by prepareAccountClose().
 */
export interface AccountClosePrepParams {
  sender: string;
  closeTo: string;
  note?: Uint8Array;
  fee?: number;
}

/**
 * Rekey transaction intent accepted by prepareRekey().
 */
export interface RekeyPrepParams {
  sender: string;
  rekeyTo: string;
  note?: Uint8Array;
  fee?: number;
}

/**
 * Key registration transaction intent accepted by prepareKeyreg().
 *
 * `mode` is required. An online registration needs the vote, selection and
 * state proof keys, the vote rounds and the key dilution; an offline one takes
 * none of them and takes
 * the account offline, which can register keys again later. A
 * nonparticipating registration, which can never be undone, isn't offered,
 * and apsigner refuses one.
 */
export interface KeyregPrepParams {
  sender: string;
  mode: "online" | "offline";
  voteKey?: Uint8Array | string;
  selectionKey?: Uint8Array | string;
  stateProofKey?: Uint8Array | string;
  voteFirst?: number | bigint;
  voteLast?: number | bigint;
  voteKeyDilution?: number | bigint;
  /**
   * Ask for consensus incentive eligibility, on an online registration only.
   * Unless the account is already eligible, the fee is raised to the 2 ALGO
   * the protocol requires; an explicit lower `fee` is refused. An eligible
   * account stays eligible and pays no extra fee.
   */
  incentiveEligible?: boolean;
  note?: Uint8Array;
  fee?: number;
}

/**
 * Raw application-call transaction intent accepted by prepareAppCall().
 */
export interface AppCallPrepParams {
  sender: string;
  appId: number | bigint;
  onComplete?: number;
  appArgs?: Uint8Array[];
  accounts?: Array<string>;
  foreignApps?: Array<number | bigint>;
  foreignAssets?: Array<number | bigint>;
  boxes?: Array<{ appIndex: number | bigint; name: Uint8Array }>;
  approvalProgram?: Uint8Array;
  clearProgram?: Uint8Array;
  numLocalInts?: number | bigint;
  numLocalByteSlices?: number | bigint;
  numGlobalInts?: number | bigint;
  numGlobalByteSlices?: number | bigint;
  extraPages?: number | bigint;
  note?: Uint8Array;
  fee?: number;
}

/**
 * ABI method-call transaction intent accepted by prepareAbiAppCall().
 */
export interface AbiAppCallPrepParams extends Omit<AppCallPrepParams, "appArgs"> {
  methodSignature: string;
  args?: unknown[];
}

/**
 * Application create transaction intent accepted by prepareAppDeploy().
 */
export interface AppDeployPrepParams {
  sender: string;
  approvalProgram: Uint8Array;
  clearProgram: Uint8Array;
  numLocalInts?: number | bigint;
  numLocalByteSlices?: number | bigint;
  numGlobalInts?: number | bigint;
  numGlobalByteSlices?: number | bigint;
  extraPages?: number | bigint;
  appArgs?: Uint8Array[];
  accounts?: Array<string>;
  foreignApps?: Array<number | bigint>;
  foreignAssets?: Array<number | bigint>;
  boxes?: Array<{ appIndex: number | bigint; name: Uint8Array }>;
  optIn?: boolean;
  note?: Uint8Array;
  fee?: number;
}

/**
 * Normalized sweep group accepted by prepareSweepGroup().
 */
export interface SweepPrepParams {
  asaTransfers?: AsaTransferPrepParams[];
  payments?: PaymentPrepParams[];
}

/**
 * Account information shape accepted by auth-resolution helpers.
 */
export type AccountInfoResult =
  | AuthAddressValue
  | {
      "auth-addr"?: AuthAddressValue | null;
      auth_addr?: AuthAddressValue | null;
      authAddr?: AuthAddressValue | null;
      authAddress?: AuthAddressValue | null;
    }
  | null
  | undefined;

/**
 * An auth address as account information carries it: a string in raw algod
 * JSON, an algosdk `Address` object in algosdk v3 account models.
 */
export type AuthAddressValue = string | { toString(): string };

/**
 * Function that returns algod account information or directly returns auth addr.
 */
export type AccountInfoLookup = (
  address: string,
) => AccountInfoResult | Promise<AccountInfoResult>;

/**
 * Effective signer information for one account.
 */
export interface ResolvedAuthAddress {
  address: string;
  /**
   * The account whose key signs: the address itself, the address it is
   * rekeyed to, or, for a rotating account, the account itself at every
   * stage.
   */
  authAddress: string;
  isRekeyed: boolean;
  /**
   * The auth address the chain reports, empty when the account signs for
   * itself. For a rotating account that has rotated it is the current
   * stage's address, which the signer does not list as a key; authAddress
   * stays the account.
   */
  chainAuthAddress: string;
  keyInfo: KeyInfo;
}

/**
 * Describes modifications made by the server during signing.
 */
export interface MutationReport {
  /** Number of dummy transactions added for LSig budget */
  dummiesAdded?: number;
  /** True if group ID was computed/recomputed */
  groupIdChanged?: boolean;
  /** Indices of transactions with modified fees (0-based) */
  feesModified?: number[];
  /** Total fee increase in microAlgos (for dummy fees) */
  totalFeesDelta?: number;
  /** Number of transactions in original request */
  originalCount?: number;
  /** Number of transactions in signed response */
  finalCount?: number;
  /** Number of pre-signed transactions included as-is */
  passthroughCount?: number;
  /** Number of foreign transactions not signed by this signer */
  foreignCount?: number;
  /** Human-readable reason (e.g., "lsig_budget") */
  reason?: string;
}

/**
 * Response from the /sign endpoint.
 */
export interface GroupSignResponse {
  /** Array of signed transactions (hex-encoded msgpack) */
  signed?: string[];
  /** Modifications made by server (undefined if none) */
  mutations?: MutationReport;
}

/** Result of ordinary executable signing followed by client-side algod simulation. */
export interface SimulationResult {
  txIds: string[];
  transactions: string[];
  /**
   * The signed group that was simulated, one canonical msgpack-encoded
   * signed transaction per entry, in order. Empty for an unsigned
   * simulation.
   */
  signedGroup: Uint8Array[];
  mutations?: MutationReport;
  response: modelsv2.SimulateResponse;
  /**
   * Whether the group did anything but pass. A node answer without exactly
   * one group result, an object holding one transaction result per
   * transaction, checked less than the group, so it is a failure too.
   */
  failed: boolean;
  /**
   * Why it failed: the node's failure message; "the node reported a failure
   * without a message" when it set failed-at alone; or that the node
   * returned no result for the group, more than one, a result that is not an
   * object, or the wrong number of transaction results. Empty when it passed.
   */
  failureMessage: string;
}

/**
 * Standard signer HTTP error body for non-2xx responses.
 *
 * `code` carries a stable machine-readable classification (see ErrorCodes);
 * branch on `code`, never on `error` message text. Every apsigner error
 * response sets `code`.
 */
export interface ErrorResponse {
  error: string;
  code?: string;
}

/**
 * Stable machine-readable signer error codes carried in ErrorResponse.code.
 * These mirror the signer wire contract (pkg/signerapi/error_codes.go in the
 * aplane repo).
 */
export const ErrorCodes = {
  BadRequest: "bad_request",
  Unauthorized: "unauthorized",
  Forbidden: "forbidden",
  Locked: "locked",
  NotFound: "not_found",
  Unavailable: "unavailable",
  CacheRefresh: "cache_refresh",
  CosignerRequired: "cosigner_required",
  RekeyTargetNotListed: "rekey_target_not_listed",
  /** A rotating account (rotating1) was sent to an ordinary signing endpoint. */
  RotatingSigningRequired: "rotating_signing_required",
  /** 409, temporary: the signer has not yet found the account's live stage. */
  RotatingStageUnproven: "rotating_stage_unproven",
  /** 409: the account's authorizer moved between prepare and sign; no signature was released. */
  RotatingStageChanged: "rotating_stage_changed",
  /**
   * 409: the rotating spend's validity window is not acceptable at the round
   * the signer read. This attempt released no signature; rebuild the validity
   * rounds and prepare again.
   */
  RotatingWindowNotCurrent: "rotating_window_not_current",
  /**
   * 403: a transaction rekeys an account, its own address included, to an
   * aplane key this signer holds that is not a valid rekey target
   * (`validRekeyTarget` false). Nothing was signed.
   */
  RekeyTargetNotValid: "rekey_target_not_valid",
  /**
   * 409: a generation, or its preparation, gave a label another aplane key on
   * the node holds. A generation whose answer was lost may hold it, so list
   * the keys before choosing another label.
   */
  LabelInUse: "label_in_use",
  /**
   * 409: a policy read named a snapshot the node has moved on from: its
   * policy, ASA set or network mapping changed. Read the policy context again.
   */
  PolicySnapshotChanged: "policy_snapshot_changed",
  /**
   * 409: an asset lookup named an asset the node's ASA set already has, built
   * in or added. Nothing was read.
   */
  AssetInSet: "asset_in_set",
  /**
   * 429, temporary: the caller is past its budget for the operation, such as
   * 20 asset lookups a minute. Retry later.
   */
  RateLimited: "rate_limited",
  Internal: "internal",
} as const;

export type ErrorCode = (typeof ErrorCodes)[keyof typeof ErrorCodes];

/**
 * Response from the /keys endpoint.
 */
export interface KeysResponse {
  /** Array of key information */
  keys: KeyInfo[];
}

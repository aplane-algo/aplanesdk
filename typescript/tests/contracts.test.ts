// SPDX-License-Identifier: MIT
// Copyright (C) 2026 APlane Project LLC

import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "crypto";
import * as fs from "fs";
import * as path from "path";
import { fileURLToPath } from "url";
import { SignerClient } from "../src/client.js";
import {
  COMPONENT_PATH_LISTED_REKEY,
  COMPONENT_PATH_SPEND,
  COMPONENT_PATH_SPENDING_REKEY,
  componentNeedsCosignerFor,
  ErrorCodes,
} from "../src/types.js";
import { fakePayment, signedHex, signerFetch } from "./fakeSigner.js";
import type {
  CancelSignResponse,
  ComponentRequest,
  ComponentResponse,
  AssemblyRequest,
  AssemblyResponse,
  RotatingPrepareRequest,
  RotatingPrepareResponse,
  RotatingSignRequest,
  RotatingSignResponse,
  RotatingRecoverRequest,
  RotatingRecoverResponse,
} from "../src/types.js";

interface MockFetch {
  (...args: any[]): Promise<any>;
  mock: { calls: any[][] };
  mockResolvedValueOnce(val: any): MockFetch;
  /** Queue a response computed from the call's arguments. */
  mockImplementationOnce(fn: (...args: any[]) => any): MockFetch;
  mockReset(): void;
}

function createMockFetch(): MockFetch {
  const calls: any[][] = [];
  const queue: any[] = [];

  const fn = ((...args: any[]) => {
    calls.push(args);
    const entry = queue.shift();
    if (!entry) return Promise.reject(new Error("mock: no queued response"));
    return Promise.resolve(entry.compute ? entry.compute(...args) : entry.value);
  }) as MockFetch;

  fn.mock = { calls };
  fn.mockResolvedValueOnce = (val) => {
    queue.push({ value: val });
    return fn;
  };
  fn.mockImplementationOnce = (impl) => {
    queue.push({ compute: impl });
    return fn;
  };
  fn.mockReset = () => {
    calls.length = 0;
    queue.length = 0;
  };

  return fn;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixtureDir = path.resolve(__dirname, "../../contracts/signerapi");
const contractSchemaVersion = 1;
const hashManifestName = "SHA256SUMS";
const contractMetadataFiles = new Set([
  "fixture_manifest.json",
  "error_codes.json",
  "error_code_classifications.json",
]);

function fixture(name: string): any {
  return JSON.parse(fs.readFileSync(path.join(fixtureDir, name), "utf-8"));
}

function committedFixtureNames(): string[] {
  return fs
    .readdirSync(fixtureDir)
    .filter((name) => name.endsWith(".json") && !contractMetadataFiles.has(name))
    .sort();
}

function expectedFixtureNames(): string[] {
  const manifest = fixture("fixture_manifest.json");
  assert.equal(manifest.schema_version, contractSchemaVersion);
  const names = [...manifest.fixtures].sort();
  assert.equal(new Set(names).size, names.length);
  for (const name of names) {
    assert.equal(name.endsWith(".json"), true);
    assert.equal(contractMetadataFiles.has(name), false);
  }
  return names;
}

function sdkErrorCodes(): string[] {
  return Object.values(ErrorCodes).sort();
}

function readHashManifest(): Record<string, string> {
  const hashes: Record<string, string> = {};
  const lines = fs.readFileSync(path.join(fixtureDir, hashManifestName), "utf-8").split(/\r?\n/);
  lines.forEach((rawLine, index) => {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) return;
    const fields = line.split(/\s+/);
    assert.equal(fields.length, 2, `${hashManifestName}:${index + 1}`);
    const [digest, name] = fields;
    assert.match(digest, /^[0-9a-f]{64}$/);
    assert.notEqual(name, hashManifestName);
    assert.equal(path.basename(name), name);
    assert.equal(Object.hasOwn(hashes, name), false);
    hashes[name] = digest;
  });
  return hashes;
}

function computedHashes(): Record<string, string> {
  const hashes: Record<string, string> = {};
  for (const name of fs.readdirSync(fixtureDir)) {
    const fullPath = path.join(fixtureDir, name);
    if (fs.statSync(fullPath).isFile() && name !== hashManifestName) {
      hashes[name] = createHash("sha256").update(fs.readFileSync(fullPath)).digest("hex");
    }
  }
  return hashes;
}

const originalFetch = globalThis.fetch;
const mockFetch = createMockFetch();

describe("signer API contract fixtures", () => {
  beforeEach(() => {
    mockFetch.mockReset();
    globalThis.fetch = mockFetch as any;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it("accounts for every committed fixture", () => {
    const expected = expectedFixtureNames();
    assert.deepEqual(committedFixtureNames(), expected);
    for (const name of expected) {
      assert.doesNotThrow(() => fixture(name), name);
    }
  });

  it("matches signer API error-code fixtures", () => {
    const codes = fixture("error_codes.json");
    assert.equal(codes.schema_version, contractSchemaVersion);
    assert.deepEqual([...codes.codes].sort(), sdkErrorCodes());

    const classifications = fixture("error_code_classifications.json");
    assert.equal(classifications.schema_version, contractSchemaVersion);
    assert.deepEqual(Object.keys(classifications.classifications).sort(), sdkErrorCodes());
    for (const classification of Object.values(classifications.classifications)) {
      assert.equal(String(classification).trim().length > 0, true);
    }
  });

  it("matches the contract hash manifest", () => {
    assert.deepEqual(computedHashes(), readHashManifest());
  });

  it("encodes mixed group sign request wire fields", () => {
    // The fixture's addresses and bytes are placeholders, and the client only
    // builds requests it could verify the answer to, so this builds the same
    // shape from real values and compares field for field.
    const client = new SignerClient("http://localhost:11270");
    const signTxn = fakePayment(41, 42);
    const foreignTxn = fakePayment(43, 44);
    const presigned = signedHex(fakePayment(45, 46));
    const auth = signTxn.sender.toString();

    const body = (client as any).buildSignRequestBody(
      [signTxn, null, foreignTxn],
      [auth, null, null],
      {
        [auth]: {
          preimage: Buffer.from("secret"),
          recipient: new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd]),
        },
      },
      { 1: Buffer.from(presigned, "hex") },
      { 2: { programBytes: 1600, argumentBytes: 1423, maxOpcodeCost: 20000 } },
    );

    const expected = fixture("group_sign_request_mixed.json");
    delete expected.requests[0].app_call_info;
    assert.deepEqual(
      body.requests.map((request: any) => Object.keys(request).sort()),
      expected.requests.map((request: any) => Object.keys(request).sort()),
    );
    const [sign, passthrough, foreign] = body.requests;
    assert.equal(sign.auth_address, auth);
    assert.match(sign.txn_bytes_hex, /^5458/);
    assert.deepEqual(sign.lsig_args, expected.requests[0].lsig_args);
    assert.deepEqual(passthrough, { signed_txn_hex: presigned });
    assert.match(foreign.txn_bytes_hex, /^5458/);
    assert.deepEqual(foreign.lsig_resources, expected.requests[2].lsig_resources);
  });

  it("maps /keys wire fields to public KeyInfo fields", async () => {
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("keys_response_generic.json"),
    });

    const client = new SignerClient("http://localhost:11270");
    const keys = await client.listKeys(true);

    assert.equal(keys.length, 3);
    assert.equal(keys[0].authorizationKind, "ed25519");
    assert.equal(keys[1].publicKeyHex, "ffeeddccbbaa99887766554433221100");
    assert.equal(keys[1].keyType, "example.generic-policy.v1");
    assert.equal(keys[1].authorizationKind, "logic_sig");
    assert.equal(keys[1].logicSigResources?.default?.programBytes, 512);
    assert.equal(keys[1].isGenericLsig, true);
    assert.equal(keys[1].signingArgs?.[0].name, "preimage");
    assert.equal(keys[1].signingArgs?.[0].label, "Preimage");
    assert.equal(keys[1].signingArgs?.[0].required, true);
    assert.equal(keys[1].signingArgs?.[0].byteLength, 32);
    assert.deepEqual(keys.map((key) => key.validRekeyTarget), [true, false, true]);
    assert.deepEqual(keys.map((key) => key.label), [undefined, "treasury-timelock", undefined]);
    assert.deepEqual(keys.map((key) => key.generatedBy), [
      "system:product-admin",
      "agent:SHA256:EXAMPLEFINGERPRINT000000000000000000000000000",
      undefined,
    ]);
  });

  it("maps /keytypes wire fields to public KeyTypeInfo fields", async () => {
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("keytypes_response_full.json"),
    });

    const client = new SignerClient("http://localhost:11270");
    const keyTypes = await client.listKeyTypes();
    const nativeFalcon = keyTypes[1];
    assert.equal(nativeFalcon.keyType, "native.falcon1024");
    assert.equal(nativeFalcon.authorizationKind, "native_pq");

    const genericPolicy = keyTypes[2];

    assert.equal(genericPolicy.keyType, "example.generic-policy.v1");
    assert.equal(genericPolicy.displayName, "Generic Policy");
    assert.equal(genericPolicy.authorizationKind, "logic_sig");
    assert.equal(genericPolicy.mnemonicWordCount, 0);
    assert.equal(genericPolicy.mnemonicImport, false);
    assert.deepEqual(keyTypes.map((keyType) => keyType.validRekeyTarget), [true, true, false]);
    assert.equal(genericPolicy.creationParams?.[1].paramType, "address[]");
    assert.equal(genericPolicy.creationParams?.[1].minItems, 1);
    assert.equal(genericPolicy.creationParams?.[1].maxItems, 8);
    assert.equal(genericPolicy.creationParams?.[2].min, 1);
    assert.equal(genericPolicy.creationParams?.[2].max, 999999999);
    assert.equal(genericPolicy.creationParams?.[3].maxLength, 32);
    assert.equal(genericPolicy.creationParams?.[3].inputModes?.[1].name, "sha256");
    assert.equal(genericPolicy.creationParams?.[3].inputModes?.[1].transform, "sha256");
    assert.equal(genericPolicy.creationParams?.[3].inputModes?.[1].byteLength, 32);
    assert.equal(genericPolicy.creationParams?.[3].inputModes?.[1].inputType, "bytes");
    assert.equal(genericPolicy.creationParams?.[4].paramType, "select");
    assert.deepEqual(genericPolicy.creationParams?.[4].options, ["lab-cosigner", "backup-cosigner"]);
    assert.equal(genericPolicy.runtimeArgs?.[0].label, "Preimage");
    assert.equal(genericPolicy.runtimeArgs?.[0].required, true);
    assert.equal(genericPolicy.runtimeArgs?.[0].byteLength, 32);
  });

  it("carries /status rotating entries through to StatusResponse", async () => {
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("status_response_rotating.json"),
    });

    const client = new SignerClient("http://localhost:11270");
    const status = await client.getStatus();

    assert.equal(status.rotating?.length, 3);
    assert.equal(status.rotating?.[0].classification, "unknown");
    assert.equal(status.rotating?.[0].cached_entries, 5120);
    assert.equal(status.rotating?.[0].preparation, "unresolved");
    assert.equal(status.rotating?.[1].preparation, "ready");
    assert.equal(status.rotating?.[0].recovery?.stopped, "allowance exhausted");
    assert.equal(status.rotating?.[1].stage, 0);
    assert.deepEqual(status.rotating?.[0].recovery?.lookup, {
      outcome: "candidate",
      stage: 418,
      probe: "missed",
      tx_id: "SPENDTXID0000000000000000000000000000000000000000000",
      round: 123400,
    });
    assert.equal(status.rotating?.[1].recovery, undefined);
    assert.equal(status.rotating?.[2].preparation, "locating");
    assert.equal(status.rotating?.[2].recovery?.active, true);
    // Fields left out read as their zero values; the stage, a pointer in Go,
    // is left out.
    assert.deepEqual(status.rotating?.[2].recovery?.lookup, { outcome: "unavailable", probe: "", tx_id: "", round: 0 });
    const recoverReq = fixture("rotating_recover_request.json") as RotatingRecoverRequest;
    assert.equal(recoverReq.action, "start");
    assert.equal(recoverReq.stage, 10000);
    const recoverResp = fixture("rotating_recover_response.json") as RotatingRecoverResponse;
    assert.equal(recoverResp.grant_id, 3);
    assert.equal(recoverResp.recovery.active, true);
    const cancelResp = fixture("rotating_recover_response_lookup.json") as RotatingRecoverResponse;
    assert.equal(cancelResp.action, "cancel");
    assert.equal(cancelResp.recovery.active, false);
    assert.equal(cancelResp.recovery.lookup?.outcome, "candidate");
    assert.equal(cancelResp.recovery.lookup?.stage, 418);
    assert.equal(cancelResp.recovery.lookup?.probe, "already_cached");
  });

  it("reads a lookup stage or round beyond 2^53 from /status rather than refusing the answer", async () => {
    // Both come from the signer's Indexer and are only reported, so they
    // cannot make /status, which a send reads, unreadable.
    const body = fixture("status_response_rotating.json");
    body.rotating[0].recovery.lookup.stage = 2 ** 63;
    body.rotating[0].recovery.lookup.round = 2 ** 60;
    mockFetch.mockResolvedValueOnce({ status: 200, ok: true, json: async () => body });
    const status = await new SignerClient("http://localhost:11270").getStatus();
    assert.equal(status.rotating?.[0].recovery?.lookup?.stage, 2 ** 63);
    assert.equal(status.rotating?.[0].recovery?.lookup?.round, 2 ** 60);
  });

  it("refuses a /status answer whose lookup is of the wrong type", async () => {
    const body = fixture("status_response_rotating.json");
    body.rotating[0].recovery.lookup.outcome = 5;
    mockFetch.mockResolvedValueOnce({ status: 200, ok: true, json: async () => body });
    await assert.rejects(new SignerClient("http://localhost:11270").getStatus(), /lookup\.outcome is not a string/);
  });

  it("maps /status wire fields to public StatusResponse fields", async () => {
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("status_response_ready.json"),
    });

    const client = new SignerClient("http://localhost:11270");
    const status = await client.getStatus();

    assert.equal(status.nodeRole, "signer");
    assert.equal(status.role, "agent");
    assert.equal(status.agentChanges, "review");
    assert.match(status.buildVersion || "", /^v0\.30\.0 /);
    assert.equal(status.state, "unlocked");
    assert.equal(status.signerLocked, false);
    assert.equal(status.keyCount, 37);
    assert.equal(status.keysetRevision, 4);
    assert.equal(status.approvalWaitSeconds, 60);
    assert.deepEqual(status.warnings, [
      "deleted archive emergency reserve is consumed; authenticated prune is required",
    ]);
  });

  it("maps /sign/cancel response state", () => {
    const result = fixture("cancel_sign_response_success.json") as CancelSignResponse;

    assert.equal(result.state, "canceled");
  });

  it("maps optional /keys template provenance fields", async () => {
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => ({
        keys: [
          {
            address: "ADDR1",
            public_key_hex: "abcd",
            key_type: "example.generic-policy.v1",
            template_provenance_status: "conflict",
            template_provenance_note: "template fingerprint differs",
          },
        ],
      }),
    });

    const client = new SignerClient("http://localhost:11270");
    const keys = await client.listKeys(true);

    assert.equal(keys[0].templateProvenanceStatus, "conflict");
    assert.equal(keys[0].templateProvenanceNote, "template fingerprint differs");
  });

  it("ignores retired /keys template aliases", async () => {
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => ({
        keys: [
          {
            address: "ADDR1",
            public_key_hex: "abcd",
            key_type: "example.generic-policy.v1",
            template_status: "conflict",
            template_warning: "template fingerprint differs",
          },
        ],
      }),
    });

    const client = new SignerClient("http://localhost:11270");
    const keys = await client.listKeys(true);

    assert.equal(keys[0].templateProvenanceStatus, undefined);
    assert.equal(keys[0].templateProvenanceNote, undefined);
    assert.equal("templateStatus" in keys[0], false);
  });

  it("maps cosigner component and cosigned key metadata", async () => {
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("keys_response_component.json"),
    });

    const client = new SignerClient("http://localhost:11270");
    const component = (await client.listKeys(true))[0];
    assert.equal(component.keyType, "aplane.witness-falcon1024.v1");
    assert.equal(component.isWitnessKey, true);
    // Witness rows are not spending accounts, so the signer omits the field.
    assert.equal(component.authorizationKind, undefined);

    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("keys_response_plain_host.json"),
    });
    const plain = (await client.listKeys(true))[0];
    assert.equal(plain.keyType, "aplane.falcon1024.v1");
    assert.equal(plain.authorizationKind, "logic_sig");
    assert.ok(plain.parameters?.cosigner_public_key);
    // A plain host has no bounds, and so no fee ceiling: never a zero one.
    assert.equal(plain.host?.contract, "plain1");
    assert.equal(plain.host?.bounds, undefined);
  });

  it("maps authorizationKind for a native-PQ spending key", async () => {
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("keys_response_generic.json"),
    });

    const client = new SignerClient("http://localhost:11270");
    const nativePq = (await client.listKeys(true))[2];
    assert.equal(nativePq.keyType, "native.falcon1024");
    assert.equal(nativePq.authorizationKind, "native_pq");
    // A native-PQ spending key carries no LogicSig profile. Callers must use
    // authorizationKind, not the absence of resources, to classify it.
    assert.equal(nativePq.logicSigResources, undefined);
  });

  it("maps /plan mutation wire fields to public MutationReport fields", async () => {
    // The fixture's transactions are placeholders, and the client checks a
    // plan against its request, so the response here is one a signer could
    // return for this request. Its report must use the fixture's wire fields.
    const wire = fixture("group_plan_response_mutated.json").mutations;
    let sent: any;
    mockFetch.mockImplementationOnce((url: unknown, init?: { body?: string }) => {
      const response = signerFetch({ feeRaise: { 0: 1000 }, dummies: 1 })(url, init);
      return {
        ...response,
        json: async () => {
          sent = await response.json();
          return sent;
        },
      };
    });

    const client = new SignerClient("http://localhost:11270");
    const signedTxn = fakePayment(41, 42);
    const foreignTxn = fakePayment(43, 44);

    const plan = await client.planGroup([signedTxn, foreignTxn], [signedTxn.sender.toString(), null]);

    for (const field of Object.keys(sent.mutations)) {
      assert.ok(field in wire, `fixture has no mutation field ${field}`);
    }
    assert.equal(plan.transactions.length, 3);
    assert.equal(plan.mutations?.dummiesAdded, wire.dummies_added);
    assert.equal(plan.mutations?.groupIdChanged, wire.group_id_changed);
    assert.deepEqual(plan.mutations?.feesModified, [0]);
    assert.equal(plan.mutations?.totalFeesDelta, wire.total_fees_delta);
    assert.equal(plan.mutations?.originalCount, wire.original_count);
    assert.equal(plan.mutations?.finalCount, wire.final_count);
    assert.equal(plan.mutations?.foreignCount, wire.foreign_count);
  });

  it("maps /admin/generate response fields", async () => {
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("admin_generate_response_generic.json"),
    });

    const client = new SignerClient("http://localhost:11270");
    const generated = await client.generateKey("example.generic-policy.v1", {
      unlock_round: "123456",
    });

    assert.equal(generated.address, "GENERATEDADDR0000000000000000000000000000000000000000000");
    assert.equal(generated.keyType, "example.generic-policy.v1");
    assert.equal(generated.parameters?.unlock_round, "123456");
    assert.deepEqual(generated.warnings, ["example.generic-policy.v1 is deprecated."]);
  });

  it("sends the /admin/generate and /admin/generate/prepare request fixture", async () => {
    const request = fixture("admin_generate_request_generic.json");
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("admin_generate_response_generic.json"),
    });
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("admin_generate_prepare_response_plain_host.json"),
    });

    const client = new SignerClient("http://localhost:11270");
    await client.generateKey(request.key_type, request.parameters, request.label);
    await client.prepareGenerateKey(request.key_type, request.parameters, request.label);

    const [generate, prepare] = mockFetch.mock.calls;
    assert.equal(generate[0], "http://localhost:11270/admin/generate");
    assert.equal(prepare[0], "http://localhost:11270/admin/generate/prepare");
    assert.deepEqual(JSON.parse(generate[1].body), request);
    assert.deepEqual(JSON.parse(prepare[1].body), request);
  });

  it("maps /admin/generate/prepare response fields", async () => {
    const wire = fixture("admin_generate_prepare_response_plain_host.json");
    mockFetch.mockResolvedValueOnce({ status: 200, ok: true, json: async () => wire });

    const client = new SignerClient("http://localhost:11270");
    const preparation = await client.prepareGenerateKey("aplane.falcon1024.v1", {
      cosigner: "cosigner:falcon1024:EXAMPLE",
      rekey_authority: "spending_key",
    });

    assert.equal(preparation.keyType, "aplane.falcon1024.v1");
    assert.deepEqual(preparation.parameters, wire.parameters);
    assert.equal(preparation.host?.contract, "plain1");
    assert.equal(preparation.host?.rekey, "spending_key");
    assert.equal(preparation.host?.bounds, undefined);
    assert.equal(preparation.host?.argumentLayout.length, 2);
    // A preparation names its cosigner by Witness Key ID: the account and
    // its program do not exist yet.
    assert.equal(preparation.host?.cosigner?.componentKeyType, "aplane.witness-falcon1024.v1");
    assert.equal(preparation.host?.cosigner?.componentKeyId, "cosigner:falcon1024:EXAMPLE");
    assert.equal(preparation.host?.cosigner?.publicKeyHex, undefined);
    assert.deepEqual(preparation.host?.cosigner?.requiredOn, ["spend", "spending_rekey"]);
    assert.deepEqual(preparation.warnings, wire.warnings);
    assert.equal("address" in preparation, false);
  });

  it("maps /cosigners response fields", async () => {
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("cosigners_response.json"),
    });

    const cosigners = await new SignerClient("http://localhost:11270").listCosigners();

    assert.deepEqual(cosigners, [
      {
        name: "corridor-cosigner",
        componentKeyType: "aplane.witness-falcon1024.v1",
        componentKeyId: "cosigner:falcon1024:EXAMPLE",
      },
      {
        name: "lab-ed25519",
        componentKeyType: "aplane.witness-ed25519.v1",
        componentKeyId: "cosigner:ed25519:EXAMPLE",
      },
    ]);
  });

  it("maps /policy/context response fields", async () => {
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("policy_context_response.json"),
    });

    const policyContext = await new SignerClient("http://localhost:11270").getPolicyContext();

    assert.deepEqual(policyContext, {
      nodeRole: "signer",
      rulesVersion: 1,
      networks: [
        { network: "mainnet", genesisHash: "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=" },
        { network: "testnet", genesisHash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=" },
      ],
      assets: [
        {
          network: "mainnet",
          genesisHash: "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=",
          assetId: 31566704,
          name: "USDC",
          unitName: "USDC",
          decimals: 6,
          origin: "builtin",
        },
        {
          // No token names this asset's chain on the node.
          network: undefined,
          genesisHash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=",
          assetId: 12345,
          name: "Widget",
          unitName: "WDG",
          decimals: 2,
          origin: "operator",
        },
      ],
      contextSha256: "1".repeat(64),
      policySetSha256: "2".repeat(64),
      snapshotSha256: "3".repeat(64),
    });
  });

  it("maps /policy/default and /policy/keys response fields, keeping the document text", async () => {
    const reads: Array<[string, (client: SignerClient, selector: string) => Promise<any>]> = [
      ["policy_document_response_default.json", (client) => client.getDefaultPolicy()],
      ["policy_document_response_own.json", (client, selector) => client.getKeyPolicy(selector)],
    ];
    for (const [name, read] of reads) {
      const wire = fixture(name);
      mockFetch.mockResolvedValueOnce({ status: 200, ok: true, json: async () => wire });

      const document = await read(new SignerClient("http://localhost:11270"), wire.selector);

      assert.deepEqual(document, {
        selector: wire.selector,
        source: wire.source,
        document: wire.document,
        sha256: wire.sha256,
        snapshotSha256: "3".repeat(64),
      });
      assert.equal(typeof document.document, "string");
      assert.equal(createHash("sha256").update(document.document).digest("hex"), document.sha256);
    }
    assert.equal(mockFetch.mock.calls[0][0], "http://localhost:11270/policy/default");
    assert.equal(
      mockFetch.mock.calls[1][0],
      `http://localhost:11270/policy/keys/${fixture("policy_document_response_own.json").selector}`,
    );
  });

  it("sends the /assets/lookup request fixture and maps the response", async () => {
    const request = fixture("asset_lookup_request.json");
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("asset_lookup_response.json"),
    });

    const asset = await new SignerClient("http://localhost:11270").lookupAsset(request.network, request.asset_id);

    const [url, init] = mockFetch.mock.calls[0];
    assert.equal(url, "http://localhost:11270/assets/lookup");
    assert.deepEqual(JSON.parse(init.body), request);
    const creator = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ";
    assert.deepEqual(asset, {
      network: "testnet",
      genesisHash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=",
      assetId: 12345,
      name: "Widget",
      unitName: "WDG",
      decimals: 2,
      // 2^64-1 stays the exact decimal string.
      total: "18446744073709551615",
      defaultFrozen: false,
      url: "https://example.com/widget",
      creator,
      manager: creator,
      reserve: undefined,
      freeze: undefined,
      clawback: undefined,
    });
  });

  it("maps /admin/generate component response fields", async () => {
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("admin_generate_response_component.json"),
    });

    const client = new SignerClient("http://localhost:11270");
    const generated = await client.generateKey("aplane.witness-falcon1024.v1");

    assert.equal(generated.address, "ROGAFDACF7ASC3EMZRWNKVM73NXHO4P6O4EB7ZXWER37SM63BMFQ");
    assert.equal(generated.publicKeyHex.length, 3586);
    assert.match(generated.publicKeyHex, /^0+$/);
    assert.equal(generated.keyType, "aplane.witness-falcon1024.v1");
    assert.equal(generated.isWitnessKey, true);
    assert.equal(generated.warnings, undefined);
  });

  it("round-trips cosigner component and assembly fixture DTOs", () => {
    const unifiedComponentReq = fixture("component_request.json") as ComponentRequest;
    assert.equal(unifiedComponentReq.targets[0].kind, "base");
    const unifiedComponentResp = fixture("component_response.json") as ComponentResponse;
    assert.ok(unifiedComponentResp.components[0].assembly_receipt);

    const unifiedReq = fixture("assembly_request_mixed.json") as AssemblyRequest;
    assert.equal(unifiedReq.targets !== undefined && "kind" in unifiedReq.targets[0], false);
    // A listed rekey assembles without a cosigner signature.
    assert.equal(unifiedReq.targets?.[0].cosigner_signature, undefined);
    const unifiedResp = fixture("assembly_response.json") as AssemblyResponse;
    assert.equal(unifiedResp.signed_group.length, 3);

  });

  it("round-trips rotating fixture DTOs as wire shapes", () => {
    const prepareReq = fixture("rotating_prepare_request.json") as RotatingPrepareRequest;
    assert.equal(prepareReq.txn_bytes_hex.length > 0, true);
    const prepareResp = fixture("rotating_prepare_response.json") as RotatingPrepareResponse;
    assert.equal(prepareResp.target, prepareResp.stage + 1);
    assert.equal(prepareResp.transactions.length, 2);
    assert.equal(prepareResp.mutations?.dummies_added, 1);
    assert.equal(prepareResp.mutations?.group_id_changed, true);
    assert.deepEqual(prepareResp.mutations?.fees_modified, [0]);
    const signReq = fixture("rotating_sign_request.json") as RotatingSignRequest;
    assert.deepEqual(signReq.transactions, prepareResp.transactions);
    assert.deepEqual(signReq.app_call_info, { mode: "abi", method: "withdraw(uint64)void" });
    const signResp = fixture("rotating_sign_response.json") as RotatingSignResponse;
    assert.equal(signResp.signed.length, 2);
    assert.equal(signResp.target, signResp.stage + 1);
    assert.equal(signResp.group_id.length > 0, true);
  });

  it("accepts the canonical component request through runtime validation", async () => {
    mockFetch
      .mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => fixture("status_response_ready.json"),
      })
      .mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => fixture("component_response.json"),
      });

    const client = new SignerClient("http://localhost:11270");
    const response = await client.requestComponents(fixture("component_request.json") as ComponentRequest);
    assert.equal(response.components[0].kind, "base");
  });

  it("refuses a component request whose batch label names no place in a batch", async () => {
    const client = new SignerClient("http://localhost:11270");
    for (const batch of [
      { position: 0, count: 2 },
      { position: 3, count: 2 },
      { position: 1, count: 0 },
      { position: 1, count: 100001 },
      { position: 1.5, count: 2 },
      { position: 1, count: 2, total: 2 },
      [1, 2],
      "1 of 2",
    ]) {
      const request = { ...(fixture("component_request.json") as ComponentRequest), batch } as ComponentRequest;
      await assert.rejects(client.requestComponents(request), /batch/);
    }
    assert.equal(mockFetch.mock.calls.length, 0);
  });

  it("takes a component request whose batch label is null as one without a label", async () => {
    mockFetch
      .mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => fixture("status_response_ready.json"),
      })
      .mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => fixture("component_response.json"),
      });
    const client = new SignerClient("http://localhost:11270");
    const request = { ...(fixture("component_request.json") as ComponentRequest), batch: null } as unknown as ComponentRequest;
    const response = await client.requestComponents(request);
    assert.equal(response.components[0].kind, "base");
  });

  it("projects bounded inventory layer3 policy", async () => {
    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("keys_response_bounded.json"),
    });
    const client = new SignerClient("http://localhost:11270");
    const keys = await client.listKeys(true);
    const key = keys[0];
    assert.equal(key.signingFlow, undefined);
    assert.equal(key.logicSigResources?.spend?.programBytes, 5169);
    assert.equal(key.logicSigResources?.spend?.argumentBytes, 1423);
    assert.deepEqual(key.host?.bounds, {
      spendEffects: ["pay", "axfer", "asset_opt_in"],
      maxFee: 10000,
      layer3Policy: "fixed_allowlist",
    });
    assert.equal(key.host?.contract, "bounded2");
    assert.equal(key.host?.rekey, "refused");
    assert.deepEqual(
      key.host?.argumentLayout.map((slot) => slot.source),
      ["base_signature"],
    );
    assert.equal(key.logicSigResources?.spendingRekey?.argumentBytes, 1423);
    assert.deepEqual(key.host?.argumentLayout[0].paths, {
      spend: "required",
      spendingRekey: "required",
      listedRekey: "required",
    });
    assert.equal(key.logicSigResources?.listedRekey?.argumentBytes, 1423);
    const corridor = keys[1];
    assert.equal(corridor.signingFlow, "cosigned2");
    assert.equal(corridor.cosignerComponentKeyType, "aplane.witness-falcon1024.v1");
    assert.ok(corridor.host?.cosigner?.publicKeyHex);
    assert.ok(corridor.host?.cosigner?.componentKeyId);
    assert.deepEqual(corridor.host?.cosigner?.requiredOn, ["spend"]);
    assert.equal(corridor.host?.contract, "bounded2");
    assert.equal(corridor.host?.rekey, "refused");
    const rekeyOnly = keys[2];
    assert.equal(rekeyOnly.signingFlow, "cosigned2");
    assert.equal(rekeyOnly.host?.rekey, "spending_key");
    assert.deepEqual(rekeyOnly.host?.cosigner?.requiredOn, ["spending_rekey"]);
    assert.equal(rekeyOnly.logicSigResources?.spend?.argumentBytes, 1423);
    assert.equal(rekeyOnly.logicSigResources?.spendingRekey?.argumentBytes, 2846);

    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("keytypes_response_bounded.json"),
    });
    const keyTypes = await client.listKeyTypes();
    const keyType = keyTypes[0];
    assert.equal(keyType.host?.bounds?.layer3Policy, "fixed_allowlist");
    assert.equal(keyType.host?.contract, "bounded2");
    assert.equal(keyType.host?.rekey, "refused");
    const corridorType = keyTypes[1];
    assert.equal(corridorType.signingFlow, "cosigned2");
    assert.equal(corridorType.perKeyContract, undefined);
    assert.deepEqual(corridorType.cosignerComponentKeyTypes, ["aplane.witness-falcon1024.v1"]);
    assert.deepEqual(corridorType.host?.cosigner?.requiredOn, ["spend"]);
    assert.equal(corridorType.host?.rekey, "refused");

    mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => fixture("keytypes_response_per_key.json"),
    });
    const [perKeyType] = await client.listKeyTypes();
    assert.equal(perKeyType.perKeyContract, true);
    assert.equal(perKeyType.signingFlow, undefined);
    assert.equal(perKeyType.host, undefined);
    assert.deepEqual(perKeyType.cosignerComponentKeyTypes, [
      "aplane.witness-falcon1024.v1",
      "aplane.witness-ed25519.v1",
    ]);
  });

  it("componentNeedsCosignerFor follows required_on", () => {
    const base = { target_index: 0, kind: "base" as const, signature_scheme: "aplane.falcon1024.v1" };
    assert.equal(componentNeedsCosignerFor({ ...base, path: COMPONENT_PATH_SPEND }, [COMPONENT_PATH_SPEND, COMPONENT_PATH_SPENDING_REKEY]), true);
    assert.equal(componentNeedsCosignerFor({ ...base, path: COMPONENT_PATH_SPENDING_REKEY }, [COMPONENT_PATH_SPEND, COMPONENT_PATH_SPENDING_REKEY]), true);
    assert.equal(componentNeedsCosignerFor({ ...base, path: COMPONENT_PATH_LISTED_REKEY }, [COMPONENT_PATH_SPEND, COMPONENT_PATH_SPENDING_REKEY]), false);
    assert.equal(componentNeedsCosignerFor({ ...base, path: COMPONENT_PATH_SPEND }, [COMPONENT_PATH_SPEND]), true);
    assert.equal(componentNeedsCosignerFor({ ...base, path: COMPONENT_PATH_SPENDING_REKEY }, [COMPONENT_PATH_SPEND]), false);
    assert.equal(componentNeedsCosignerFor({ ...base, path: COMPONENT_PATH_LISTED_REKEY }, [COMPONENT_PATH_SPEND]), false);
    assert.equal(componentNeedsCosignerFor({ ...base, path: COMPONENT_PATH_SPEND }, [COMPONENT_PATH_SPENDING_REKEY]), false);
    assert.equal(componentNeedsCosignerFor({ ...base, path: COMPONENT_PATH_SPENDING_REKEY }, [COMPONENT_PATH_SPENDING_REKEY]), true);
    assert.equal(componentNeedsCosignerFor({ ...base, path: COMPONENT_PATH_LISTED_REKEY }, [COMPONENT_PATH_SPENDING_REKEY]), false);
    assert.equal(componentNeedsCosignerFor(base, [COMPONENT_PATH_SPEND]), false);
  });

});

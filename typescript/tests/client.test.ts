// SPDX-License-Identifier: MIT
// Copyright (C) 2026 APlane Project LLC

import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import algosdk from "algosdk";
import {
  SignerClient,
  boundedFeeCeiling,
  cosignedDummyLogicSigResources,
  signPreparedCosignedGroup,
  simulatePreparedCosignedGroup,
} from "../src/client.js";
import { DUMMY_OPCODE_COST, DUMMY_PROGRAM } from "../src/verify.js";
import {
  ErrorCodes,
  KEY_TYPE_WITNESS_FALCON1024,
  SIGNING_FLOW_COSIGNED2,
  type HostInfo,
} from "../src/types.js";
import {
  AuthenticationError,
  SigningRejectedError,
  SignerUnavailableError,
  SignerError,
  KeyNotFoundError,
  KeyDeletionError,
} from "../src/errors.js";
import { parseEnrollmentReply, requestEnrollment, requestEnrollmentFromEnv } from "../src/utils.js";
import { bytesToBase64, bytesToHex, hexToBytes, signedGroupFromHex, encodeTransaction, encodeLsigArgs } from "../src/encoding.js";
import {
  loadClientEndpointRegistry,
  loadConfig,
  resolveClientEndpoint,
} from "../src/config.js";
import { preparedGroupToSignRequests } from "../src/prepared.js";
import {
  authorize,
  fakeAccount,
  fakeAddress,
  fakeLogicSigAccount,
  fakePQAccount,
  fakePayment,
  signEntries,
  signedHex,
  signerFetch,
} from "./fakeSigner.js";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as net from "net";
import { generateKeyPairSync } from "node:crypto";

// --- Mock fetch helper ---

interface MockFetch {
  (...args: any[]): Promise<any>;
  mock: { calls: any[][] };
  mockResolvedValueOnce(val: any): MockFetch;
  mockRejectedValueOnce(err: any): MockFetch;
  /** Queue a response computed from the call's arguments. */
  mockImplementationOnce(fn: (...args: any[]) => any): MockFetch;
  mockReset(): void;
}

function createMockFetch(): MockFetch {
  const calls: any[][] = [];
  const queue: Array<{ type: "resolve" | "reject" | "compute"; value: any }> = [];

  const fn = ((...args: any[]) => {
    calls.push(args);
    const entry = queue.shift();
    if (!entry) return Promise.reject(new Error("mock: no queued response"));
    if (entry.type === "reject") return Promise.reject(entry.value);
    if (entry.type === "compute") {
      try {
        return Promise.resolve(entry.value(...args));
      } catch (error) {
        return Promise.reject(error);
      }
    }
    return Promise.resolve(entry.value);
  }) as MockFetch;

  fn.mock = { calls };
  fn.mockResolvedValueOnce = (val) => {
    queue.push({ type: "resolve", value: val });
    return fn;
  };
  fn.mockRejectedValueOnce = (err) => {
    queue.push({ type: "reject", value: err });
    return fn;
  };
  fn.mockImplementationOnce = (impl) => {
    queue.push({ type: "compute", value: impl });
    return fn;
  };
  fn.mockReset = () => {
    calls.length = 0;
    queue.length = 0;
  };

  return fn;
}

// A peer that sends its SSH identification and then closes before the
// handshake completes. ssh2 reports this with close (no error) and clears its
// readyTimeout, so setup must fail on close rather than wait for a deadline.
async function withEarlyClosingSSHPeer(
  prefix: string,
  run: (port: number, keyPath: string, knownHostsPath: string) => Promise<void>,
): Promise<void> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const sockets = new Set<net.Socket>();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.end("SSH-2.0-aplane-test\r\n");
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const { privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
    publicKeyEncoding: { type: "pkcs1", format: "pem" },
  });
  const keyPath = path.join(tmpDir, "id_rsa");
  fs.writeFileSync(keyPath, privateKey, { mode: 0o600 });
  try {
    await run(address.port, keyPath, path.join(tmpDir, "known_hosts"));
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true });
  }
}

function settlesWithin<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const watchdog = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`did not settle within ${ms}ms`)), ms);
  });
  return Promise.race([promise, watchdog]).finally(() => clearTimeout(timer));
}

async function waitForSocketsToClose(sockets: Set<net.Socket>): Promise<void> {
  const deadline = Date.now() + 1_000;
  while (sockets.size > 0 && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

function cosignedTestResources() {
  return { programBytes: 1612, argumentBytes: 1423, maxOpcodeCost: 20000 };
}

// --- Setup global fetch mock ---

const originalFetch = globalThis.fetch;
const mockFetch = createMockFetch();
globalThis.fetch = mockFetch as any;

function queueStatusResponse(
  approvalWaitSeconds: number = 60,
  keysetRevision: number = 4,
): void {
  mockFetch.mockResolvedValueOnce({
    status: 200,
    ok: true,
    json: async () => ({
      state: "unlocked",
      signer_locked: false,
      key_count: 37,
      keyset_revision: keysetRevision,
      approval_wait_seconds: approvalWaitSeconds,
    }),
  });
}

function testAddress(seed: number): string {
  const bytes = new Uint8Array(32);
  bytes[31] = seed;
  return algosdk.encodeAddress(bytes);
}

function mockAlgod(accounts: Record<string, any>): any {
  return {
    getTransactionParams: () => ({
      do: async () => ({
        fee: 1000n,
        minFee: 1000n,
        flatFee: false,
        firstValid: 1n,
        lastValid: 100n,
        genesisHash: new Uint8Array(32),
        genesisID: "testnet-v1",
      }),
    }),
    accountInformation: (address: string) => ({
      do: async () => accounts[address],
    }),
  };
}

// The keys the signer of a cosigned test holds, by address. The cosigned flow
// reads the signer's keys and picks by the position's auth address, so a test
// names the signer's key beside the position that uses it with held(), and
// signCosignedWithHeldKeys has the user client answer key lookups with those.
const heldKeys = new Map<string, unknown>();
beforeEach(() => {
  heldKeys.clear();
});

/** Record key as the signer's key for a position; return the position. */
function held<T>(position: T, key?: { address: string }): T {
  if (key) heldKeys.set(key.address, key);
  return position;
}

const listHeldKeys = async () => Array.from(heldKeys.values());

// A test that sets its own key lookup on the client keeps it.
function signCosignedWithHeldKeys(
  options: Parameters<typeof signPreparedCosignedGroup>[0],
): ReturnType<typeof signPreparedCosignedGroup> {
  const user = options.userClient as any;
  const ownLookup =
    user &&
    Object.prototype.hasOwnProperty.call(user, "listKeysIfKeysetChanged") &&
    user.listKeysIfKeysetChanged !== listHeldKeys;
  if (user && !ownLookup) {
    user.listKeysIfKeysetChanged = listHeldKeys;
  }
  return signPreparedCosignedGroup(options);
}

// Restore on process exit
process.on("exit", () => {
  globalThis.fetch = originalFetch;
});

// --- Tests ---

describe("SignerClient", () => {
  beforeEach(() => {
    mockFetch.mockReset();
  });

  describe("health", () => {
    it("returns true when signer is healthy", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
      });

      const client = new SignerClient("http://localhost:11270");
      const result = await client.health();

      assert.equal(result, true);
      assert.equal(mockFetch.mock.calls[0][0], "http://localhost:11270/health");
      assert.equal(mockFetch.mock.calls[0][1].method, "GET");
    });

    it("returns false when signer is unavailable", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 503,
        ok: false,
      });

      const client = new SignerClient("http://localhost:11270");
      const result = await client.health();

      assert.equal(result, false);
    });

    it("returns false on network error", async () => {
      mockFetch.mockRejectedValueOnce(new Error("Network error"));

      const client = new SignerClient("http://localhost:11270");
      const result = await client.health();

      assert.equal(result, false);
    });
  });

  describe("getStatus", () => {
    it("returns authenticated signer status", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          state: "unlocked",
          signer_locked: false,
          key_count: 37,
          keyset_revision: 4,
          approval_wait_seconds: 60,
          warnings: ["authenticated prune is required"],
        }),
      });

      const client = new SignerClient("http://localhost:11270");
      const status = await client.getStatus();

      assert.equal(status.keysetRevision, 4);
      assert.equal(status.approvalWaitSeconds, 60);
      assert.deepEqual(status.warnings, ["authenticated prune is required"]);
      assert.equal(mockFetch.mock.calls[0][0], "http://localhost:11270/status");
      assert.equal(mockFetch.mock.calls[0][1].method, "GET");
    });

    it("returns locked state as successful status data", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          state: "locked",
          signer_locked: true,
          key_count: 0,
          keyset_revision: 2,
        }),
      });

      const client = new SignerClient("http://localhost:11270");
      const status = await client.getStatus();

      assert.equal(status.state, "locked");
      assert.equal(status.signerLocked, true);
    });

    it("throws AuthenticationError on 401", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 401,
        ok: false,
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(client.getStatus(), AuthenticationError);
    });
  });

  describe("listKeys", () => {
    it("returns list of keys", async () => {
      const mockKeys = {
        keys: [
          {
            address: "ADDR1",
            public_key_hex: "abc123",
            key_type: "native.ed25519",
            is_generic_lsig: false,
          },
          {
            address: "ADDR2",
            public_key_hex: "def456",
            key_type: "aplane.falcon1024.v1",
            logic_sig_resources: {
              spend: { program_bytes: 1612, argument_bytes: 1423, max_opcode_cost: 20000 },
            },
            is_generic_lsig: false,
            template_provenance_status: "unavailable",
            template_provenance_note: "template fingerprint unavailable",
          },
        ],
      };

      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => mockKeys,
      });

      const client = new SignerClient("http://localhost:11270");
      const keys = await client.listKeys();

      assert.equal(keys.length, 2);
      assert.equal(keys[0].address, "ADDR1");
      assert.equal(keys[0].keyType, "native.ed25519");
      assert.equal(keys[1].address, "ADDR2");
      assert.equal(keys[1].logicSigResources?.spend?.programBytes, 1612);
      assert.equal(keys[1].templateProvenanceStatus, "unavailable");
      assert.equal(keys[1].templateProvenanceNote, "template fingerprint unavailable");
    });

    it("reads valid_rekey_target as sent, and false when left out or null", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          keys: [
            { address: "ADDR1", key_type: "native.ed25519", valid_rekey_target: true },
            { address: "ADDR2", key_type: "aplane.htlc.v1", valid_rekey_target: false },
            { address: "ADDR3", key_type: "native.ed25519" },
            { address: "ADDR4", key_type: "native.ed25519", valid_rekey_target: null },
          ],
        }),
      });

      const keys = await new SignerClient("http://localhost:11270").listKeys(true);

      assert.deepEqual(keys.map((key) => key.validRekeyTarget), [true, false, false, false]);
    });

    it("reads bounds without max_fee as the tightest ceiling, and absent bounds as none", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          keys: [
            { address: "ADDR1", key_type: "aplane.falcon1024.v1", host: { contract: "bounded2", bounds: {} } },
            { address: "ADDR2", key_type: "aplane.falcon1024.v1", host: { contract: "plain1" } },
          ],
        }),
      });

      const keys = await new SignerClient("http://localhost:11270").listKeys(true);

      assert.equal(keys[0].host?.bounds?.maxFee, 0);
      assert.equal(keys[1].host?.bounds, undefined);
    });

    it("throws AuthenticationError on 401", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 401,
        ok: false,
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(client.listKeys(), AuthenticationError);
    });

    it("surfaces signer JSON error bodies", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 500,
        ok: false,
        json: async () => ({ error: "inventory unavailable" }),
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(client.listKeys(true), /inventory unavailable/);
    });

    it("uses cache on subsequent calls", async () => {
      const mockKeys = {
        keys: [{ address: "ADDR1", key_type: "native.ed25519" }],
      };

      mockFetch
        .mockResolvedValueOnce({
          status: 200,
          ok: true,
          json: async () => mockKeys,
        })
        .mockResolvedValueOnce({
          status: 200,
          ok: true,
          json: async () => mockKeys,
        });

      const client = new SignerClient("http://localhost:11270");

      // First call fetches from server
      await client.listKeys();
      assert.equal(mockFetch.mock.calls.length, 1);

      // Second call uses cache
      await client.listKeys();
      assert.equal(mockFetch.mock.calls.length, 1);

      // Third call with refresh fetches again
      await client.listKeys(true);
      assert.equal(mockFetch.mock.calls.length, 2);
    });
  });

  describe("auth resolution", () => {
    const keysResponse = (...addresses: string[]) => ({
      status: 200,
      ok: true,
      json: async () => ({
        keys: addresses.map((address) => ({ address, key_type: "native.ed25519" })),
      }),
    });

    it("refreshes keys only when keyset revision changes", async () => {
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse("ADDR1"));
      queueStatusResponse(60, 1);
      queueStatusResponse(60, 2);
      mockFetch.mockResolvedValueOnce(keysResponse("ADDR2"));

      const client = new SignerClient("http://localhost:11270");
      const first = await client.listKeysIfKeysetChanged();
      const second = await client.listKeysIfKeysetChanged();
      const third = await client.listKeysIfKeysetChanged();

      assert.deepEqual(first.map((key) => key.address), ["ADDR1"]);
      assert.deepEqual(second.map((key) => key.address), ["ADDR1"]);
      assert.deepEqual(third.map((key) => key.address), ["ADDR2"]);
      assert.equal(
        mockFetch.mock.calls.filter((call) => call[0] === "http://localhost:11270/keys").length,
        2,
      );
    });

    it("resolves self-signing accounts", async () => {
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse("SENDER"));

      const client = new SignerClient("http://localhost:11270");
      const resolved = await client.resolveAuthAddress("SENDER", () => ({}));

      assert.equal(resolved.address, "SENDER");
      assert.equal(resolved.authAddress, "SENDER");
      assert.equal(resolved.isRekeyed, false);
      assert.equal(resolved.keyInfo.address, "SENDER");
    });

    it("resolves rekeyed accounts", async () => {
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse("AUTH"));

      const client = new SignerClient("http://localhost:11270");
      const resolved = await client.resolveAuthAddress(
        "SENDER",
        () => ({ "auth-addr": "AUTH" }),
      );

      assert.equal(resolved.address, "SENDER");
      assert.equal(resolved.authAddress, "AUTH");
      assert.equal(resolved.isRekeyed, true);
      assert.equal(resolved.keyInfo.address, "AUTH");
    });

    // Audit finding 25: algosdk v3 account models carry the auth address as
    // an Address object, which never compares equal to an address string.
    it("resolves rekeyed accounts from an algosdk account model", async () => {
      const sender = testAddress(1);
      const auth = testAddress(2);
      const account = new algosdk.modelsv2.Account({
        address: sender,
        amount: 2_000_000,
        amountWithoutPendingRewards: 2_000_000,
        minBalance: 100_000,
        pendingRewards: 0,
        rewards: 0,
        round: 1,
        status: "Offline",
        totalAppsOptedIn: 0,
        totalAssetsOptedIn: 0,
        totalCreatedApps: 0,
        totalCreatedAssets: 0,
        authAddr: auth,
      });
      assert.ok(account.authAddr instanceof algosdk.Address);
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(auth));

      const client = new SignerClient("http://localhost:11270");
      const resolved = await client.resolveAuthAddress(sender, () => account as any);

      assert.equal(resolved.authAddress, auth);
      assert.equal(typeof resolved.authAddress, "string");
      assert.equal(resolved.isRekeyed, true);
      assert.equal(resolved.keyInfo.address, auth);
    });

    it("treats an account model whose auth address is its own address as not rekeyed", async () => {
      const sender = testAddress(1);
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      const resolved = await client.resolveAuthAddress(
        sender,
        () => ({ authAddr: algosdk.Address.fromString(sender) }),
      );

      assert.equal(resolved.authAddress, sender);
      assert.equal(resolved.isRekeyed, false);
    });

    // A lookup may return the auth address itself, and from algosdk that is
    // an Address object: `async (a) => (await algod.accountInformation(a).do()).authAddr`.
    it("resolves a rekeyed account from a lookup that returns an Address", async () => {
      const sender = testAddress(1);
      const auth = testAddress(2);
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(auth));

      const client = new SignerClient("http://localhost:11270");
      const resolved = await client.resolveAuthAddress(
        sender,
        async () => algosdk.Address.fromString(auth),
      );

      assert.equal(resolved.authAddress, auth);
      assert.equal(typeof resolved.authAddress, "string");
      assert.equal(resolved.isRekeyed, true);
      assert.equal(resolved.keyInfo.address, auth);
    });

    it("reads a lookup that returns the account's own Address as not rekeyed", async () => {
      const sender = testAddress(1);
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      const resolved = await client.resolveAuthAddress(
        sender,
        () => algosdk.Address.fromString(sender),
      );
      assert.equal(resolved.isRekeyed, false);
      assert.equal(resolved.authAddress, sender);
    });

    it("rejects rekeyed accounts whose auth address is not signable", async () => {
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse("SENDER"));

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.resolveAuthAddress("SENDER", () => ({ "auth-addr": "AUTH" })),
        /not signable/,
      );
    });
  });

  describe("prep helpers", () => {
    const keysResponse = (address: string) => ({
      status: 200,
      ok: true,
      json: async () => ({
        keys: [{ address, key_type: "native.ed25519" }],
      }),
    });

    it("prepares payment transactions", async () => {
      const sender = testAddress(1);
      const receiver = testAddress(2);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      const prepared = await client.preparePayment(algod, {
        sender,
        receiver,
        amount: 10_000,
        fee: 1000,
      });

      assert.equal(prepared.authAddress, sender);
      assert.equal("signerKey" in prepared, false);
      assert.equal((prepared.transaction as any).payment.receiver.toString(), receiver);
      assert.equal(String((prepared.transaction as any).fee), "1000");
      assert.equal(prepared.checks?.[0].name, "payment_balance");
    });

    it("prepares a payment for a rekeyed sender whose auth address is an Address object", async () => {
      const sender = testAddress(1);
      const auth = testAddress(3);
      const receiver = testAddress(2);
      const algod = mockAlgod({
        [sender]: {
          amount: 2_000_000,
          minBalance: 100_000,
          authAddr: algosdk.Address.fromString(auth),
        },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(auth));

      const client = new SignerClient("http://localhost:11270");
      const prepared = await client.preparePayment(algod, {
        sender,
        receiver,
        amount: 10_000,
        fee: 1000,
      });

      assert.equal(prepared.authAddress, auth);
      assert.equal((prepared.transaction as any).sender.toString(), sender);
    });

    it("treats a set fee as flat microAlgos", async () => {
      const sender = testAddress(1);
      const receiver = testAddress(2);
      const algod = mockAlgod({ [sender]: { amount: 2_000_000, minBalance: 100_000 } });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      const prepared = await client.preparePayment(algod, {
        sender,
        receiver,
        amount: 10_000,
        fee: 5000, // must be a flat 5000, never EstimateSize*5000
      });

      assert.equal(String((prepared.transaction as any).fee), "5000");
    });

    it("applies an explicit zero fee as a flat zero", async () => {
      const sender = testAddress(1);
      const receiver = testAddress(2);
      const algod = mockAlgod({ [sender]: { amount: 2_000_000, minBalance: 100_000 } });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      const prepared = await client.preparePayment(algod, {
        sender,
        receiver,
        amount: 10_000,
        fee: 0,
      });

      assert.equal(String((prepared.transaction as any).fee), "0");
    });

    it("rejects payment transactions with insufficient funds", async () => {
      const sender = testAddress(1);
      const receiver = testAddress(2);
      const algod = mockAlgod({
        [sender]: { amount: 101_000, minBalance: 100_000 },
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.preparePayment(algod, { sender, receiver, amount: 10_000 }),
        /insufficient funds/,
      );
    });

    it("checks payment sufficiency exactly above 2^53 microAlgos", async () => {
      // balance 2^53, amount 2^53 + 1: a Number()-based check rounds the amount
      // down to 2^53 and would wrongly accept; the BigInt check rejects.
      const sender = testAddress(1);
      const receiver = testAddress(2);
      const algod = mockAlgod({
        [sender]: { amount: 9007199254740992n, minBalance: 0n },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.preparePayment(algod, {
          sender,
          receiver,
          amount: 9007199254740993n,
          fee: 0,
        }),
        /insufficient funds/,
      );
    });

    it("prepares ASA transfer transactions", async () => {
      const sender = testAddress(1);
      const receiver = testAddress(2);
      const algod = mockAlgod({
        [sender]: {
          amount: 2_000_000,
          minBalance: 100_000,
          assets: [{ assetId: 1001, amount: 25 }],
        },
        [receiver]: {
          amount: 2_000_000,
          minBalance: 100_000,
          assets: [{ assetId: 1001, amount: 0 }],
        },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      const prepared = await client.prepareAsaTransfer(algod, {
        sender,
        receiver,
        assetId: 1001,
        amount: 5,
      });

      assert.equal(prepared.authAddress, sender);
      assert.equal(String((prepared.transaction as any).assetTransfer.assetIndex), "1001");
      assert.equal(String((prepared.transaction as any).assetTransfer.amount), "5");
      assert.equal(prepared.checks?.[0].name, "asa_transfer");
    });

    it("rejects ASA transfers when the receiver is not opted in", async () => {
      const sender = testAddress(1);
      const receiver = testAddress(2);
      const algod = mockAlgod({
        [sender]: {
          amount: 2_000_000,
          minBalance: 100_000,
          assets: [{ assetId: 1001, amount: 25 }],
        },
        [receiver]: {
          amount: 2_000_000,
          minBalance: 100_000,
          assets: [],
        },
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.prepareAsaTransfer(algod, {
          sender,
          receiver,
          assetId: 1001,
          amount: 5,
        }),
        /receiver is not opted into asset/,
      );
    });

    it("prepares ASA opt-ins", async () => {
      const sender = testAddress(1);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      const prepared = await client.prepareAsaOptIn(algod, {
        sender,
        assetId: 1001,
      });

      const assetTransfer = (prepared.transaction as any).assetTransfer;
      assert.equal(assetTransfer.receiver.toString(), sender);
      assert.equal(String(assetTransfer.amount), "0");
      assert.equal(prepared.checks?.[0].name, "asa_opt_in");
    });

    it("prepares ASA opt-outs", async () => {
      const sender = testAddress(1);
      const closeTo = testAddress(2);
      const algod = mockAlgod({
        [sender]: {
          amount: 2_000_000,
          minBalance: 100_000,
          assets: [{ assetId: 1001, amount: 25 }],
        },
        [closeTo]: {
          amount: 2_000_000,
          minBalance: 100_000,
          assets: [{ assetId: 1001, amount: 0 }],
        },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      const prepared = await client.prepareAsaOptOut(algod, {
        sender,
        assetId: 1001,
        closeTo,
      });

      const assetTransfer = (prepared.transaction as any).assetTransfer;
      assert.equal(assetTransfer.closeRemainderTo.toString(), closeTo);
      assert.equal(prepared.checks?.[0].name, "asa_opt_out");
    });

    it("prepares account closes", async () => {
      const sender = testAddress(1);
      const closeTo = testAddress(2);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      const prepared = await client.prepareAccountClose(algod, {
        sender,
        closeTo,
      });

      assert.equal((prepared.transaction as any).payment.closeRemainderTo.toString(), closeTo);
      assert.equal(prepared.checks?.[0].name, "account_close");
    });

    it("rejects account closes with ASA holdings", async () => {
      const sender = testAddress(1);
      const closeTo = testAddress(2);
      const algod = mockAlgod({
        [sender]: {
          amount: 2_000_000,
          minBalance: 100_000,
          assets: [{ assetId: 1001, amount: 0 }],
        },
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.prepareAccountClose(algod, { sender, closeTo }),
        /ASA holdings/,
      );
    });

    it("prepares rekeys", async () => {
      const sender = testAddress(1);
      const rekeyTo = testAddress(2);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
        [rekeyTo]: { amount: 2_000_000, minBalance: 100_000 },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      const prepared = await client.prepareRekey(algod, { sender, rekeyTo });

      assert.equal((prepared.transaction as any).rekeyTo.toString(), rekeyTo);
      assert.equal(prepared.checks?.[0].name, "rekey");
    });

    for (const [flow, want] of [
      ["rotating1", /rotating account/],
      ["rotating2", /signing flow "rotating2"/],
    ] as const) {
      it(`refuses rekeys to a ${flow} signer key`, async () => {
        const sender = testAddress(1);
        const rekeyTo = testAddress(2);
        const algod = mockAlgod({
          [sender]: { amount: 2_000_000, minBalance: 100_000 },
          [rekeyTo]: { amount: 2_000_000, minBalance: 100_000 },
        });
        queueStatusResponse(60, 1);
        mockFetch.mockResolvedValueOnce({
          status: 200,
          ok: true,
          json: async () => ({
            keys: [
              { address: sender, key_type: "native.ed25519" },
              { address: rekeyTo, key_type: "test.rotating", signing_flow: flow },
            ],
          }),
        });

        const client = new SignerClient("http://localhost:11270");
        await assert.rejects(client.prepareRekey(algod, { sender, rekeyTo }), want);
      });
    }

    it("rejects a rekey chain when the target's lookup returns an Address", async () => {
      const sender = testAddress(1);
      const rekeyTo = testAddress(2);
      const other = testAddress(3);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
        // The auth address itself, as algosdk carries it.
        [rekeyTo]: algosdk.Address.fromString(other),
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.prepareRekey(algod, { sender, rekeyTo }),
        new RegExp(`rekey target is itself rekeyed to ${other}`),
      );
    });

    it("rejects rekey chains", async () => {
      const sender = testAddress(1);
      const rekeyTo = testAddress(2);
      const other = testAddress(3);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
        [rekeyTo]: { amount: 2_000_000, minBalance: 100_000, authAddr: other },
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.prepareRekey(algod, { sender, rekeyTo }),
        /rekey target is itself rekeyed/,
      );
    });

    // The mode is always explicit, so a forgotten key never takes an account
    // offline.
    it("requires a keyreg mode", async () => {
      const sender = testAddress(1);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
      });
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.prepareKeyreg(algod, { sender } as any),
        /mode is required: "online" or "offline"/,
      );
      await assert.rejects(
        client.prepareKeyreg(algod, { sender, mode: "part" } as any),
        /mode "part" is not "online" or "offline"/,
      );
    });

    it("requires participation keys for an online keyreg", async () => {
      const sender = testAddress(1);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.prepareKeyreg(algod, { sender, mode: "online" }),
        /voteKey is required/,
      );
      // The network refuses an online keyreg without a state proof key.
      await assert.rejects(
        client.prepareKeyreg(algod, { ...onlineKeyreg(sender), stateProofKey: undefined }),
        /stateProofKey is required/,
      );
    });

    // The fee, including the 2 ALGO incentive fee, must be payable without
    // going below the minimum balance.
    it("refuses an unaffordable keyreg fee", async () => {
      const sender = testAddress(1);
      const algod = mockAlgod({
        [sender]: { amount: 1_600_000, minBalance: 100_000 },
      });
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.prepareKeyreg(algod, { ...onlineKeyreg(sender), incentiveEligible: true }),
        /insufficient funds for keyreg fee: available 1500000, fee 2000000/,
      );
    });

    // Like Go, 0 and an empty key count as unset on an offline keyreg.
    it("treats empty participation fields as unset on an offline keyreg", async () => {
      const sender = testAddress(1);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));
      const client = new SignerClient("http://localhost:11270");
      const prepared = await client.prepareKeyreg(algod, {
        sender,
        mode: "offline",
        voteKey: "",
        selectionKey: new Uint8Array(0),
        voteFirst: 0,
        voteLast: 0n,
        voteKeyDilution: 0,
      });
      assert.deepEqual(prepared.checks[0].data, { mode: "offline" });
    });

    const onlineKeyreg = (sender: string) => ({
      sender,
      mode: "online" as const,
      voteKey: new Uint8Array(32).fill(1),
      selectionKey: new Uint8Array(32).fill(1),
      stateProofKey: new Uint8Array(64).fill(2),
      voteFirst: 10,
      voteLast: 20,
      voteKeyDilution: 5,
    });

    it("prepares online keyreg", async () => {
      const sender = testAddress(1);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      const prepared = await client.prepareKeyreg(algod, onlineKeyreg(sender));

      const keyreg = (prepared.transaction as any).keyreg;
      assert.equal(String(keyreg.voteFirst), "10");
      assert.equal(String(keyreg.voteLast), "20");
      assert.equal(keyreg.nonParticipation, false);
      assert.ok(prepared.transaction.fee < 2_000_000n);
      assert.equal(prepared.checks[0].data?.mode, "online");
      assert.equal(prepared.checks[0].data?.incentiveFeeCharged, false);
    });

    it("prepares offline keyreg", async () => {
      const sender = testAddress(1);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      const prepared = await client.prepareKeyreg(algod, { sender, mode: "offline" });

      const keyreg = (prepared.transaction as any).keyreg;
      assert.equal(prepared.transaction.type, algosdk.TransactionType.keyreg);
      assert.equal(keyreg.voteKey, undefined);
      assert.equal(keyreg.selectionKey, undefined);
      assert.equal(keyreg.stateProofKey, undefined);
      assert.equal(keyreg.voteFirst, undefined);
      assert.equal(keyreg.nonParticipation, false);
      assert.deepEqual(prepared.checks[0].data, { mode: "offline" });
    });

    // Offline with any participation field, or with incentive eligibility, is
    // contradictory, so it is refused rather than building either registration.
    it("refuses online fields on an offline keyreg", async () => {
      const sender = testAddress(1);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
      });
      const client = new SignerClient("http://localhost:11270");
      const key32 = new Uint8Array(32).fill(1);
      const key64 = new Uint8Array(64).fill(2);
      const cases: [RegExp, Record<string, unknown>][] = [
        [/but voteKey is set/, { voteKey: key32 }],
        [/but selectionKey is set/, { selectionKey: key32 }],
        [/but stateProofKey is set/, { stateProofKey: key64 }],
        [/but voteFirst is set/, { voteFirst: 1 }],
        [/but voteLast is set/, { voteLast: 100 }],
        [/but voteKeyDilution is set/, { voteKeyDilution: 10 }],
        [/incentive eligibility needs an online keyreg/, { incentiveEligible: true }],
      ];
      for (const [want, extra] of cases) {
        await assert.rejects(client.prepareKeyreg(algod, { sender, mode: "offline", ...extra }), want);
      }
    });

    // Incentive eligibility raises the fee to the protocol's 2 ALGO, unless
    // the account is already eligible: an online re-registration keeps it.
    for (const tc of [
      { name: "not yet eligible", alreadyEligible: false, fee: undefined, wantFee: 2_000_000n, charged: true },
      { name: "a higher explicit fee is kept", alreadyEligible: false, fee: 3_000_000, wantFee: 3_000_000n, charged: true },
      { name: "already eligible", alreadyEligible: true, fee: undefined, wantFee: undefined, charged: false },
    ]) {
      it(`prepares incentive-eligible keyreg: ${tc.name}`, async () => {
        const sender = testAddress(1);
        const algod = mockAlgod({
          [sender]: { amount: 5_000_000, minBalance: 100_000, incentiveEligible: tc.alreadyEligible },
        });
        queueStatusResponse(60, 1);
        mockFetch.mockResolvedValueOnce(keysResponse(sender));

        const client = new SignerClient("http://localhost:11270");
        const prepared = await client.prepareKeyreg(algod, {
          ...onlineKeyreg(sender),
          incentiveEligible: true,
          fee: tc.fee,
        });

        if (tc.wantFee === undefined) {
          assert.ok(prepared.transaction.fee < 2_000_000n, `fee ${prepared.transaction.fee} was raised`);
        } else {
          assert.equal(prepared.transaction.fee, tc.wantFee);
        }
        assert.equal(prepared.checks[0].data?.incentiveEligible, true);
        assert.equal(prepared.checks[0].data?.incentiveFeeCharged, tc.charged);
        assert.ok(prepared.checks[0].message);
      });
    }

    // An explicit fee below the 2 ALGO the protocol needs is refused, not
    // overridden.
    it("refuses a low explicit fee on an incentive-eligible keyreg", async () => {
      const sender = testAddress(1);
      const algod = mockAlgod({
        [sender]: { amount: 5_000_000, minBalance: 100_000 },
      });
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.prepareKeyreg(algod, { ...onlineKeyreg(sender), incentiveEligible: true, fee: 0 }),
        /incentive eligibility needs a keyreg fee of at least 2000000 microAlgos, but fee is set to 0/,
      );
    });

    it("prepares raw app calls with app call info", async () => {
      const sender = testAddress(1);
      const receiver = testAddress(2);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      const prepared = await client.prepareAppCall(algod, {
        sender,
        appId: 7,
        onComplete: algosdk.OnApplicationComplete.NoOpOC,
        appArgs: [new Uint8Array([1, 2, 3])],
        accounts: [receiver],
        foreignApps: [8],
        foreignAssets: [1001],
        fee: 1000,
      });

      const appCall = (prepared.transaction as any).applicationCall;
      assert.equal(prepared.authAddress, sender);
      assert.equal(String(appCall.appIndex), "7");
      assert.deepEqual(Array.from(appCall.appArgs[0]), [1, 2, 3]);
      assert.equal(appCall.accounts[0].toString(), receiver);
      assert.equal(prepared.appCallInfo?.mode, "raw");
      assert.equal(prepared.checks?.[0].name, "app_call");
      assert.equal(preparedGroupToSignRequests({ transactions: [prepared] })[0].app_call_info?.mode, "raw");
    });

    it("prepares ABI app calls with selector and reference args", async () => {
      const sender = testAddress(1);
      const receiver = testAddress(2);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      const prepared = await client.prepareAbiAppCall(algod, {
        sender,
        appId: 7,
        methodSignature: "do(uint64,string,account,application,asset)void",
        args: [42, "hi", receiver, 8, 1002],
        foreignApps: [9],
        foreignAssets: [1001],
      });

      const appCall = (prepared.transaction as any).applicationCall;
      assert.equal(prepared.appCallInfo?.mode, "abi");
      assert.equal(prepared.appCallInfo?.method, "do(uint64,string,account,application,asset)void");
      assert.equal(appCall.appArgs.length, 6);
      assert.equal(appCall.appArgs[0].length, 4);
      assert.equal(appCall.accounts[0].toString(), receiver);
      assert.deepEqual(appCall.foreignApps.map(String), ["9", "8"]);
      assert.deepEqual(appCall.foreignAssets.map(String), ["1001", "1002"]);
      assert.deepEqual(Array.from(appCall.appArgs[3]), [1]);
      assert.deepEqual(Array.from(appCall.appArgs[4]), [2]);
      assert.deepEqual(Array.from(appCall.appArgs[5]), [1]);
      assert.equal(
        preparedGroupToSignRequests({ transactions: [prepared] })[0].app_call_info?.method,
        "do(uint64,string,account,application,asset)void",
      );
    });

    it("prepares app deploys", async () => {
      const sender = testAddress(1);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));

      const client = new SignerClient("http://localhost:11270");
      const prepared = await client.prepareAppDeploy(algod, {
        sender,
        approvalProgram: new Uint8Array([1, 2]),
        clearProgram: new Uint8Array([1]),
        numGlobalInts: 1,
        numLocalByteSlices: 1,
        extraPages: 1,
      });

      assert.equal(String((prepared.transaction as any).applicationCall.appIndex), "0");
      assert.equal(prepared.appCallInfo?.mode, "raw");
      assert.equal(prepared.checks?.[0].name, "app_deploy");
    });

    it("prepares sweep groups", async () => {
      const sender = testAddress(1);
      const receiver = testAddress(2);
      const algod = mockAlgod({
        [sender]: {
          amount: 2_000_000,
          minBalance: 100_000,
          assets: [{ assetId: 1001, amount: 25 }],
        },
        [receiver]: {
          amount: 2_000_000,
          minBalance: 100_000,
          assets: [{ assetId: 1001, amount: 0 }],
        },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));
      queueStatusResponse(60, 1);

      const client = new SignerClient("http://localhost:11270");
      const group = await client.prepareSweepGroup(algod, {
        asaTransfers: [{ sender, receiver, assetId: 1001, amount: 5 }],
        payments: [{ sender, receiver, amount: 10_000 }],
      });

      assert.equal(group.transactions.length, 2);
      assert.equal(group.checks?.[0].name, "sweep_group");
    });

    it("prepares payment groups in caller order", async () => {
      const sender = testAddress(1);
      const receiver1 = testAddress(2);
      const receiver2 = testAddress(3);
      const algod = mockAlgod({
        [sender]: { amount: 2_000_000, minBalance: 100_000 },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));
      queueStatusResponse(60, 1);

      const client = new SignerClient("http://localhost:11270");
      const group = await client.preparePaymentGroup(algod, [
        { sender, receiver: receiver1, amount: 10_000 },
        { sender, receiver: receiver2, amount: 20_000 },
      ]);

      assert.equal(group.transactions.length, 2);
      assert.equal((group.transactions[0].transaction as any).payment.receiver.toString(), receiver1);
      assert.equal((group.transactions[1].transaction as any).payment.receiver.toString(), receiver2);
      assert.equal(group.checks?.[0].name, "payment_group");
      assert.equal(group.checks?.[1].name, "group_algo_balance");
    });

    it("rejects payment groups with aggregate insufficient funds", async () => {
      const sender = testAddress(1);
      const receiver1 = testAddress(2);
      const receiver2 = testAddress(3);
      const algod = mockAlgod({
        [sender]: { amount: 121_000, minBalance: 100_000 },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));
      queueStatusResponse(60, 1);

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.preparePaymentGroup(algod, [
          { sender, receiver: receiver1, amount: 10_000, fee: 1000 },
          { sender, receiver: receiver2, amount: 10_000, fee: 1000 },
        ]),
        /group insufficient funds/,
      );
    });

    it("prepares ASA transfer groups in caller order", async () => {
      const sender = testAddress(1);
      const receiver = testAddress(2);
      const algod = mockAlgod({
        [sender]: {
          amount: 2_000_000,
          minBalance: 100_000,
          assets: [{ assetId: 1001, amount: 25 }],
        },
        [receiver]: {
          amount: 2_000_000,
          minBalance: 100_000,
          assets: [{ assetId: 1001, amount: 0 }],
        },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));
      queueStatusResponse(60, 1);

      const client = new SignerClient("http://localhost:11270");
      const group = await client.prepareAsaTransferGroup(algod, [
        { sender, receiver, assetId: 1001, amount: 5 },
        { sender, receiver, assetId: 1001, amount: 7 },
      ]);

      assert.equal(group.transactions.length, 2);
      assert.equal(String((group.transactions[0].transaction as any).assetTransfer.amount), "5");
      assert.equal(String((group.transactions[1].transaction as any).assetTransfer.amount), "7");
      assert.equal(group.checks?.[0].name, "asa_transfer_group");
      assert.equal(group.checks?.[1].name, "asa_transfer_group_balance");
    });

    it("rejects ASA transfer groups with aggregate insufficient asset balance", async () => {
      const sender = testAddress(1);
      const receiver = testAddress(2);
      const algod = mockAlgod({
        [sender]: {
          amount: 2_000_000,
          minBalance: 100_000,
          assets: [{ assetId: 1001, amount: 10 }],
        },
        [receiver]: {
          amount: 2_000_000,
          minBalance: 100_000,
          assets: [{ assetId: 1001, amount: 0 }],
        },
      });
      queueStatusResponse(60, 1);
      mockFetch.mockResolvedValueOnce(keysResponse(sender));
      queueStatusResponse(60, 1);

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.prepareAsaTransferGroup(algod, [
          { sender, receiver, assetId: 1001, amount: 6 },
          { sender, receiver, assetId: 1001, amount: 6 },
        ]),
        /ASA transfer group insufficient asset balance/,
      );
    });

    it("builds payment-first payment plus app-call groups", () => {
      const sender = testAddress(1);
      const receiver = testAddress(2);
      const suggestedParams = {
        fee: 1000n,
        minFee: 1000n,
        flatFee: true,
        firstValid: 1n,
        lastValid: 100n,
        genesisHash: new Uint8Array(32),
        genesisID: "testnet-v1",
      };
      const paymentTxn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender,
        receiver,
        amount: 1,
        suggestedParams,
      });
      const appTxn = algosdk.makeApplicationCallTxnFromObject({
        sender,
        appIndex: 7,
        onComplete: algosdk.OnApplicationComplete.NoOpOC,
        suggestedParams,
      });

      const client = new SignerClient("http://localhost:11270");
      const group = client.preparePaymentAppCallGroup(
        { transaction: paymentTxn, authAddress: "PAY_AUTH" },
        { transaction: appTxn, authAddress: "APP_AUTH", appCallInfo: { mode: "raw" } },
      );

      assert.equal(group.transactions.length, 2);
      assert.equal(group.transactions[0].authAddress, "PAY_AUTH");
      assert.equal(group.transactions[1].appCallInfo?.mode, "raw");
      assert.equal(group.checks?.[0].name, "payment_app_call_order");
    });
  });

  describe("listKeyTypes", () => {
    it("returns list of key types", async () => {
      const mockKeyTypes = {
        key_types: [
          {
            key_type: "native.ed25519",
            family: "native.ed25519",
            display_name: "Ed25519",
            description: "Standard Ed25519 key",
            authorization_kind: "ed25519",
            mnemonic_import: true,
          },
          {
            key_type: "aplane.falcon1024.v1",
            family: "falcon",
            display_name: "Falcon-1024",
            authorization_kind: "logic_sig",
            mnemonic_import: true,
            creation_params: [
              { name: "network", label: "Network", type: "string", required: true },
              {
                name: "recipients",
                label: "Recipients",
                type: "address[]",
                required: true,
              },
            ],
          },
        ],
      };

      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => mockKeyTypes,
      });

      const client = new SignerClient("http://localhost:11270");
      const types = await client.listKeyTypes();

      assert.equal(types.length, 2);
      assert.equal(types[0].keyType, "native.ed25519");
      assert.equal(types[0].family, "native.ed25519");
      assert.equal(types[0].authorizationKind, "ed25519");
      assert.equal(types[0].mnemonicImport, true);
      assert.equal(types[1].keyType, "aplane.falcon1024.v1");
      assert.equal(types[1].mnemonicImport, true);
      assert.equal(types[1].creationParams!.length, 2);
      assert.equal(types[1].creationParams![0].name, "network");
      assert.equal(types[1].creationParams![0].required, true);
      assert.equal(types[1].creationParams![1].paramType, "address[]");
    });

    it("reads valid_rekey_target as sent, and false when left out or null", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          key_types: [
            { key_type: "native.ed25519", valid_rekey_target: true },
            { key_type: "aplane.htlc.v1", valid_rekey_target: false },
            { key_type: "native.falcon1024" },
            { key_type: "aplane.falcon1024.v1", valid_rekey_target: null },
          ],
        }),
      });

      const types = await new SignerClient("http://localhost:11270").listKeyTypes();

      assert.deepEqual(types.map((type) => type.validRekeyTarget), [true, false, false, false]);
    });

    it("throws AuthenticationError on 401", async () => {
      mockFetch.mockResolvedValueOnce({ status: 401, ok: false });
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(client.listKeyTypes(), AuthenticationError);
    });
  });

  describe("generateKey", () => {
    it("generates a key and returns result", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          address: "NEWADDR123",
          key_type: "native.ed25519",
        }),
      });

      const client = new SignerClient("http://localhost:11270");
      const result = await client.generateKey("native.ed25519");

      assert.equal(result.address, "NEWADDR123");
      assert.equal(result.keyType, "native.ed25519");
    });

    it("passes parameters to server", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          address: "NEWADDR456",
          key_type: "aplane.falcon1024.v1",
          parameters: { network: "testnet" },
        }),
      });

      const client = new SignerClient("http://localhost:11270");
      const result = await client.generateKey("aplane.falcon1024.v1", { network: "testnet" });

      assert.equal(result.address, "NEWADDR456");
      assert.deepEqual(result.parameters, { network: "testnet" });

      // Verify request body
      const callArgs = mockFetch.mock.calls[0];
      const body = JSON.parse(callArgs[1].body);
      assert.equal(body.key_type, "aplane.falcon1024.v1");
      assert.deepEqual(body.parameters, { network: "testnet" });
    });

    it("throws on 401", async () => {
      mockFetch.mockResolvedValueOnce({ status: 401, ok: false });
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(client.generateKey("native.ed25519"), AuthenticationError);
    });

    for (const [label, mock] of [
      ["no body", { status: 403, ok: false }],
      ["an uncoded body", {
        status: 403,
        ok: false,
        json: async () => ({ error: "forbidden" }),
      }],
    ] as const) {
      it(`treats 403 with ${label} as a generic error, not locked`, async () => {
        mockFetch.mockResolvedValueOnce(mock);
        const client = new SignerClient("http://localhost:11270");
        await assert.rejects(client.generateKey("native.ed25519"), (error: unknown) => {
          assert.ok(error instanceof SignerError);
          assert.ok(!(error instanceof SignerUnavailableError));
          assert.equal(error.code, "");
          return true;
        });
      });
    }

    it("treats 403 with locked code as locked", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 403,
        ok: false,
        json: async () => ({ error: "signer is locked", code: "locked" }),
      });
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(client.generateKey("native.ed25519"), (err: unknown) => {
        assert.ok(err instanceof SignerUnavailableError);
        assert.equal(err.code, "locked");
        return true;
      });
    });

    it("does not treat 403 with forbidden code as locked", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 403,
        ok: false,
        json: async () => ({
          error: "key generation not allowed for node role",
          code: "forbidden",
        }),
      });
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(client.generateKey("native.ed25519"), (err: unknown) => {
        assert.ok(err instanceof SignerError);
        assert.ok(!(err instanceof SignerUnavailableError));
        assert.equal(err.code, "forbidden");
        assert.equal(err.message, "key generation not allowed for node role");
        return true;
      });
    });

    it("sends a label only when given", async () => {
      for (const label of [undefined, "", "treasury-timelock"]) {
        mockFetch.mockReset();
        mockFetch.mockResolvedValueOnce({
          status: 200,
          ok: true,
          json: async () => ({ address: "NEWADDR789", key_type: "native.ed25519" }),
        });

        await new SignerClient("http://localhost:11270").generateKey("native.ed25519", undefined, label);

        const body = JSON.parse(mockFetch.mock.calls[0][1].body);
        if (label) {
          assert.equal(body.label, label);
        } else {
          assert.equal("label" in body, false, `label ${JSON.stringify(label)} is not sent`);
        }
      }
    });

    it("keeps label_in_use on a plain SignerError", async () => {
      const message = 'label "treasury" is in use by another aplane key';
      mockFetch.mockResolvedValueOnce({
        status: 409,
        ok: false,
        json: async () => ({ error: message, code: ErrorCodes.LabelInUse }),
      });

      assert.equal(ErrorCodes.LabelInUse, "label_in_use");
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(client.generateKey("native.ed25519", undefined, "treasury"), (error: unknown) => {
        assert.ok(error instanceof SignerError);
        assert.ok(!(error instanceof SignerUnavailableError));
        assert.equal(error.code, ErrorCodes.LabelInUse);
        assert.equal(error.message, message);
        return true;
      });
    });
  });

  describe("prepareGenerateKey", () => {
    it("posts the generation request to /admin/generate/prepare and reads the preparation", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          key_type: "aplane.falcon1024.v1",
          parameters: { cosigner_public_key: "1122", rekey_authority: "spending_key" },
          host: {
            contract: "plain1",
            rekey: "spending_key",
            cosigner: {
              contract: "cosigner2",
              component_key_type: KEY_TYPE_WITNESS_FALCON1024,
              component_key_id: "cosigner:falcon1024:EXAMPLE",
              signature_max_size: 1423,
              required_on: ["spend"],
            },
          },
          warnings: ["advice"],
        }),
      });

      const client = new SignerClient("http://localhost:11270");
      const preparation = await client.prepareGenerateKey(
        "aplane.falcon1024.v1",
        { cosigner: "cosigner:falcon1024:EXAMPLE", rekey_authority: "spending_key" },
        "treasury",
      );

      const [url, init] = mockFetch.mock.calls[0];
      assert.equal(url, "http://localhost:11270/admin/generate/prepare");
      assert.equal(init.method, "POST");
      assert.deepEqual(JSON.parse(init.body), {
        key_type: "aplane.falcon1024.v1",
        parameters: { cosigner: "cosigner:falcon1024:EXAMPLE", rekey_authority: "spending_key" },
        label: "treasury",
      });
      assert.equal(preparation.keyType, "aplane.falcon1024.v1");
      assert.equal(preparation.parameters?.cosigner_public_key, "1122");
      assert.equal(preparation.host?.contract, "plain1");
      assert.equal(preparation.host?.cosigner?.componentKeyId, "cosigner:falcon1024:EXAMPLE");
      assert.equal(preparation.host?.cosigner?.publicKeyHex, undefined);
      assert.deepEqual(preparation.warnings, ["advice"]);
    });

    it("sends no label when none is given", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({ key_type: "native.ed25519" }),
      });

      const preparation = await new SignerClient("http://localhost:11270").prepareGenerateKey("native.ed25519");

      assert.deepEqual(JSON.parse(mockFetch.mock.calls[0][1].body), { key_type: "native.ed25519" });
      assert.equal(preparation.host, undefined);
    });

    it("keeps the key cache: a preparation creates nothing", async () => {
      const client = new SignerClient("http://localhost:11270");
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({ keys: [{ address: fakeAccount(6), key_type: "native.ed25519" }] }),
      });
      await client.listKeys(true);
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({ key_type: "native.ed25519" }),
      });
      await client.prepareGenerateKey("native.ed25519");

      const calls = mockFetch.mock.calls.length;
      assert.deepEqual((await client.listKeys()).map((key) => key.address), [fakeAccount(6)]);
      assert.equal(mockFetch.mock.calls.length, calls, "listKeys() answers from the cache");
    });

    it("treats 403 with locked code as locked", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 403,
        ok: false,
        json: async () => ({ error: "signer is locked", code: "locked" }),
      });
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(client.prepareGenerateKey("native.ed25519"), (err: unknown) => {
        assert.ok(err instanceof SignerUnavailableError);
        assert.equal(err.code, "locked");
        return true;
      });
    });

    it("keeps label_in_use and bad_request on a plain SignerError", async () => {
      for (const [status, code] of [[409, ErrorCodes.LabelInUse], [400, ErrorCodes.BadRequest]] as const) {
        mockFetch.mockResolvedValueOnce({
          status,
          ok: false,
          json: async () => ({ error: "refused", code }),
        });
        const client = new SignerClient("http://localhost:11270");
        await assert.rejects(client.prepareGenerateKey("native.ed25519", undefined, "treasury"), (error: unknown) => {
          assert.ok(error instanceof SignerError);
          assert.ok(!(error instanceof SignerUnavailableError));
          assert.equal(error.code, code);
          return true;
        });
      }
    });

    it("throws AuthenticationError on 401", async () => {
      mockFetch.mockResolvedValueOnce({ status: 401, ok: false });
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(client.prepareGenerateKey("native.ed25519"), AuthenticationError);
    });
  });

  describe("listCosigners", () => {
    it("returns the cosigner references", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          cosigners: [
            { name: "lab", component_key_type: KEY_TYPE_WITNESS_FALCON1024, component_key_id: "cosigner:falcon1024:EXAMPLE" },
          ],
        }),
      });

      const cosigners = await new SignerClient("http://localhost:11270").listCosigners();

      const [url, init] = mockFetch.mock.calls[0];
      assert.equal(url, "http://localhost:11270/cosigners");
      assert.equal(init.method, "GET");
      assert.deepEqual(cosigners, [
        { name: "lab", componentKeyType: KEY_TYPE_WITNESS_FALCON1024, componentKeyId: "cosigner:falcon1024:EXAMPLE" },
      ]);
    });

    it("keeps a client's forbidden refusal on a plain SignerError, not a rejection", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 403,
        ok: false,
        json: async () => ({ error: "forbidden: cosigners.view", code: ErrorCodes.Forbidden }),
      });
      await assert.rejects(new SignerClient("http://localhost:11270").listCosigners(), (error: unknown) => {
        assert.ok(error instanceof SignerError);
        assert.ok(!(error instanceof SigningRejectedError));
        assert.ok(!(error instanceof SignerUnavailableError));
        assert.equal(error.code, ErrorCodes.Forbidden);
        return true;
      });
    });

    it("treats 403 with locked code as locked", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 403,
        ok: false,
        json: async () => ({ error: "signer is locked", code: "locked" }),
      });
      await assert.rejects(new SignerClient("http://localhost:11270").listCosigners(), SignerUnavailableError);
    });

    it("throws AuthenticationError on 401", async () => {
      mockFetch.mockResolvedValueOnce({ status: 401, ok: false });
      await assert.rejects(new SignerClient("http://localhost:11270").listCosigners(), AuthenticationError);
    });
  });

  describe("policy reads", () => {
    const snapshot = "ab".repeat(32);
    const documentAnswer = (selector: string) => ({
      status: 200,
      ok: true,
      json: async () => ({ selector, source: "own", document: "{}\n", sha256: "00", snapshot_sha256: snapshot }),
    });

    it("gets /policy/context", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          node_role: "signer",
          rules_version: 1,
          networks: [{ network: "testnet", genesis_hash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=" }],
          assets: [{ genesis_hash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=", asset_id: 12345, origin: "operator" }],
          snapshot_sha256: snapshot,
        }),
      });

      const policyContext = await new SignerClient("http://localhost:11270").getPolicyContext();

      const [url, init] = mockFetch.mock.calls[0];
      assert.equal(url, "http://localhost:11270/policy/context");
      assert.equal(init.method, "GET");
      assert.equal(policyContext.rulesVersion, 1);
      assert.deepEqual(policyContext.networks, [
        { network: "testnet", genesisHash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=" },
      ]);
      assert.equal(policyContext.assets[0].network, undefined, "no token names the asset's chain");
      assert.equal(policyContext.assets[0].assetId, 12345);
      assert.equal(policyContext.assets[0].name, "");
      assert.equal(policyContext.contextSha256, "");
      assert.equal(policyContext.snapshotSha256, snapshot);
    });

    it("reads a context without networks or assets as empty", async () => {
      mockFetch.mockResolvedValueOnce({ status: 200, ok: true, json: async () => ({ node_role: "cosigner" }) });
      const policyContext = await new SignerClient("http://localhost:11270").getPolicyContext();
      assert.deepEqual(policyContext.networks, []);
      assert.deepEqual(policyContext.assets, []);
    });

    it("sends the snapshot only when given, and the selector as one escaped path segment", async () => {
      const cases: Array<[string, (client: SignerClient, pin?: string) => Promise<unknown>, string]> = [
        ["default", (client, pin) => client.getDefaultPolicy(pin), "/policy/default"],
        [fakeAddress(9), (client, pin) => client.getKeyPolicy(fakeAddress(9), pin), `/policy/keys/${fakeAddress(9)}`],
        [
          "cosigner:falcon1024:EXAMPLE",
          (client, pin) => client.getKeyPolicy("cosigner:falcon1024:EXAMPLE", pin),
          "/policy/keys/cosigner%3Afalcon1024%3AEXAMPLE",
        ],
        ["a/b?c", (client, pin) => client.getKeyPolicy("a/b?c", pin), "/policy/keys/a%2Fb%3Fc"],
      ];
      for (const [selector, call, path] of cases) {
        for (const pin of [undefined, "", snapshot]) {
          mockFetch.mockReset();
          mockFetch.mockResolvedValueOnce(documentAnswer(selector));

          const document = await call(new SignerClient("http://localhost:11270"), pin);

          const [url, init] = mockFetch.mock.calls[0];
          assert.equal(url, `http://localhost:11270${path}${pin ? `?snapshot=${pin}` : ""}`);
          assert.equal(init.method, "GET");
          assert.deepEqual(document, {
            selector,
            source: "own",
            document: "{}\n",
            sha256: "00",
            snapshotSha256: snapshot,
          });
        }
      }
    });

    it("refuses an empty selector without a request", async () => {
      await assert.rejects(new SignerClient("http://localhost:11270").getKeyPolicy(""), {
        message: "selector is required",
      });
      assert.equal(mockFetch.mock.calls.length, 0);
    });

    it("keeps forbidden, not_found, bad_request, policy_snapshot_changed and unavailable on a plain SignerError", async () => {
      const reads: Array<() => Promise<unknown>> = [
        () => new SignerClient("http://localhost:11270").getPolicyContext(),
        () => new SignerClient("http://localhost:11270").getDefaultPolicy(snapshot),
        () => new SignerClient("http://localhost:11270").getKeyPolicy(fakeAddress(9), snapshot),
      ];
      const refusals = [
        [403, ErrorCodes.Forbidden],
        [404, ErrorCodes.NotFound],
        [400, ErrorCodes.BadRequest],
        [409, ErrorCodes.PolicySnapshotChanged],
        [503, ErrorCodes.Unavailable],
      ] as const;
      for (const read of reads) {
        for (const [status, code] of refusals) {
          mockFetch.mockResolvedValueOnce({ status, ok: false, json: async () => ({ error: "refused", code }) });
          await assert.rejects(read(), (error: unknown) => {
            assert.ok(error instanceof SignerError);
            assert.ok(!(error instanceof SigningRejectedError));
            assert.ok(!(error instanceof SignerUnavailableError));
            assert.ok(!(error instanceof KeyNotFoundError));
            assert.equal(error.code, code);
            assert.equal(error.message, "refused");
            return true;
          });
        }
      }
    });

    it("treats 403 with locked code as locked and 401 as an AuthenticationError", async () => {
      for (const read of [
        () => new SignerClient("http://localhost:11270").getPolicyContext(),
        () => new SignerClient("http://localhost:11270").getDefaultPolicy(),
        () => new SignerClient("http://localhost:11270").getKeyPolicy(fakeAddress(9)),
      ]) {
        mockFetch.mockResolvedValueOnce({
          status: 403,
          ok: false,
          json: async () => ({ error: "signer is locked", code: "locked" }),
        });
        await assert.rejects(read(), SignerUnavailableError);
        mockFetch.mockResolvedValueOnce({ status: 401, ok: false });
        await assert.rejects(read(), AuthenticationError);
      }
    });
  });

  describe("lookupAsset", () => {
    const observation = {
      network: "testnet",
      genesis_hash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=",
      asset_id: 12345,
      name: "Widget",
      unit_name: "WDG",
      decimals: 2,
      total: "18446744073709551615",
      default_frozen: true,
      creator: fakeAddress(1),
      clawback: fakeAddress(2),
    };

    it("posts network and asset_id to /assets/lookup and keeps the total a string", async () => {
      mockFetch.mockResolvedValueOnce({ status: 200, ok: true, json: async () => ({ asset: observation }) });

      const asset = await new SignerClient("http://localhost:11270").lookupAsset("testnet", 12345);

      const [url, init] = mockFetch.mock.calls[0];
      assert.equal(url, "http://localhost:11270/assets/lookup");
      assert.equal(init.method, "POST");
      assert.deepEqual(JSON.parse(init.body), { network: "testnet", asset_id: 12345 });
      assert.deepEqual(asset, {
        network: "testnet",
        genesisHash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=",
        assetId: 12345,
        name: "Widget",
        unitName: "WDG",
        decimals: 2,
        total: "18446744073709551615",
        defaultFrozen: true,
        url: undefined,
        creator: fakeAddress(1),
        manager: undefined,
        reserve: undefined,
        freeze: undefined,
        clawback: fakeAddress(2),
      });
      assert.equal(typeof asset.total, "string");
      assert.equal(BigInt(asset.total), 2n ** 64n - 1n);
    });

    it("writes a bigint asset ID exactly", async () => {
      mockFetch.mockResolvedValueOnce({ status: 200, ok: true, json: async () => ({ asset: observation }) });
      await new SignerClient("http://localhost:11270").lookupAsset("testnet", 2n ** 64n - 1n);
      assert.equal(mockFetch.mock.calls[0][1].body, '{"network":"testnet","asset_id":18446744073709551615}');
    });

    it("refuses an asset ID that is not a whole number below 2^64, without a request", async () => {
      const client = new SignerClient("http://localhost:11270");
      for (const assetId of [-1, 1.5, 2n ** 64n, "12345" as unknown as number]) {
        await assert.rejects(client.lookupAsset("testnet", assetId), SignerError);
      }
      assert.equal(mockFetch.mock.calls.length, 0);
    });

    it("reads an answer without an asset as a zero observation", async () => {
      mockFetch.mockResolvedValueOnce({ status: 200, ok: true, json: async () => ({}) });
      const asset = await new SignerClient("http://localhost:11270").lookupAsset("testnet", 12345);
      assert.equal(asset.assetId, 0);
      assert.equal(asset.total, "");
      assert.equal(asset.defaultFrozen, false);
    });

    it("keeps asset_in_set, not_found, rate_limited, forbidden and unavailable on a plain SignerError", async () => {
      const refusals = [
        [409, ErrorCodes.AssetInSet],
        [404, ErrorCodes.NotFound],
        [429, ErrorCodes.RateLimited],
        [403, ErrorCodes.Forbidden],
        [400, ErrorCodes.BadRequest],
        [503, ErrorCodes.Unavailable],
      ] as const;
      for (const [status, code] of refusals) {
        mockFetch.mockResolvedValueOnce({ status, ok: false, json: async () => ({ error: "refused", code }) });
        await assert.rejects(new SignerClient("http://localhost:11270").lookupAsset("testnet", 12345), (error: unknown) => {
          assert.ok(error instanceof SignerError);
          assert.ok(!(error instanceof SigningRejectedError));
          assert.ok(!(error instanceof SignerUnavailableError));
          assert.ok(!(error instanceof KeyNotFoundError));
          assert.equal(error.code, code);
          return true;
        });
      }
      assert.equal(ErrorCodes.AssetInSet, "asset_in_set");
      assert.equal(ErrorCodes.RateLimited, "rate_limited");
      assert.equal(ErrorCodes.PolicySnapshotChanged, "policy_snapshot_changed");
    });

    it("treats 403 with locked code as locked and 401 as an AuthenticationError", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 403,
        ok: false,
        json: async () => ({ error: "signer is locked", code: "locked" }),
      });
      await assert.rejects(new SignerClient("http://localhost:11270").lookupAsset("testnet", 12345), SignerUnavailableError);
      mockFetch.mockResolvedValueOnce({ status: 401, ok: false });
      await assert.rejects(new SignerClient("http://localhost:11270").lookupAsset("testnet", 12345), AuthenticationError);
    });
  });

  describe("deleteKey", () => {
    it("deletes a key successfully", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({}),
      });

      const client = new SignerClient("http://localhost:11270");
      const result = await client.deleteKey("ADDR_TO_DELETE");
      assert.equal(result, undefined);
    });

    it("throws KeyDeletionError on 404", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 404,
        ok: false,
        json: async () => ({ error: "Key not found: MISSING" }),
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(client.deleteKey("MISSING"), KeyDeletionError);
    });

    it("throws on 401", async () => {
      mockFetch.mockResolvedValueOnce({ status: 401, ok: false });
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(client.deleteKey("ADDR"), AuthenticationError);
    });
  });

  describe("specialized low-level endpoints", () => {
    it("posts component signing requests to /sign/component", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          request_id: "sdk-generated",
          components: [
            {
              target_index: 0,
              kind: "cosigner",
              signature: "aabb",
              signature_scheme: KEY_TYPE_WITNESS_FALCON1024,
            },
          ],
        }),
      });

      const client = new SignerClient("http://localhost:11270");
      const result = await client.requestComponents({
        request_id: "sdk-generated",
        group_bytes_hex: ["5458aa"],
        targets: [{ target_index: 0, kind: "cosigner", component_key: "COMPONENT" }],
      });

      assert.equal(result.components[0].signature, "aabb");
      assert.equal(mockFetch.mock.calls[0][0], "http://localhost:11270/sign/component");
      assert.equal(mockFetch.mock.calls[0][1].method, "POST");
      // The SSH connection carries the client's identity; no header does.
      assert.equal(mockFetch.mock.calls[0][1].headers.Authorization, undefined);
      const body = JSON.parse(mockFetch.mock.calls[0][1].body);
      assert.match(body.request_id, /^sdk-/);
      assert.equal(body.targets[0].kind, "cosigner");
      assert.equal(body.targets[0].component_key, "COMPONENT");
    });

    it("rejects a cosigner key on the deny-all default", async () => {
      const witnessKeyId = "A".repeat(52);
      const message = "cosigner policy rejected request: txn 1: [transaction_type:pay] "
        + "pay transactions are rejected by policy";
      mockFetch.mockResolvedValueOnce({
        status: 403,
        ok: false,
        json: async () => ({ error: message, code: "forbidden" }),
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.requestComponents({
          group_bytes_hex: ["5458aa"],
          targets: [{ target_index: 0, kind: "cosigner", component_key: witnessKeyId }],
        }),
        (error: unknown) => {
          assert.ok(error instanceof SigningRejectedError);
          assert.equal(error.code, "forbidden");
          assert.equal(error.message, message);
          return true;
        },
      );
      assert.equal(mockFetch.mock.calls.length, 1);
      assert.equal(mockFetch.mock.calls[0][0], "http://localhost:11270/sign/component");
    });

    it("rejects malformed component signing responses", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({ request_id: "sdk-test" }),
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.requestComponents({
          group_bytes_hex: ["5458aa"],
          targets: [{ target_index: 0, kind: "cosigner" }],
        }),
        { message: /invalid component response: components array is empty/ },
      );
    });

    it("rejects component signatures for unrequested targets", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          request_id: "sdk-component",
          components: [{
            target_index: 1,
            kind: "cosigner",
            signature: "aabb",
            signature_scheme: KEY_TYPE_WITNESS_FALCON1024,
          }],
        }),
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.requestComponents({
          request_id: "sdk-component",
          group_bytes_hex: ["5458aa", "5458bb"],
          targets: [{ target_index: 0, kind: "cosigner" }],
          contextual_positions: [{ target_index: 1 }],
        }),
        { message: /indices or kinds do not match request/ },
      );
    });

    it("rejects component signatures outside the frozen group", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          request_id: "sdk-component",
          components: [{
            target_index: 2,
            kind: "cosigner",
            signature: "aabb",
            signature_scheme: KEY_TYPE_WITNESS_FALCON1024,
          }],
        }),
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.requestComponents({
          request_id: "sdk-component",
          group_bytes_hex: ["5458aa"],
          targets: [{ target_index: 0, kind: "cosigner", component_key: "COMPONENT" }],
        }),
        { message: /invalid component response: component 1 target_index is outside the frozen group/ },
      );
    });

    it("posts cosigned assembly requests to /sign/assemble", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          request_id: "sdk-assembly",
          signed_group: ["ccdd"],
        }),
      });

      const client = new SignerClient("http://localhost:11270");
      const assembly = {
        request_id: "sdk-assembly",
        group_bytes_hex: ["5458aa"],
        targets: [
          {
            target_index: 0,
            auth_address: "BOUNDED",
            base_signatures: ["aabb"],
            assembly_receipt: "eeff",
            cosigner_signature: "bbcc",
          },
        ],
      };
      const result = await client.requestAssemble(assembly);

      // An answer to some other request is refused.
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({ request_id: "sdk-someone-elses", signed_group: ["ccdd"] }),
      });
      await assert.rejects(
        client.requestAssemble(assembly),
        /invalid assembly response: request_id "sdk-someone-elses" does not match the request's "sdk-assembly"/,
      );

      assert.deepEqual(result.signed_group, ["ccdd"]);
      assert.equal(mockFetch.mock.calls[0][0], "http://localhost:11270/sign/assemble");
      const body = JSON.parse(mockFetch.mock.calls[0][1].body);
      assert.match(body.request_id, /^sdk-/);
      assert.equal("kind" in body.targets[0], false);
      assert.equal(body.targets[0].auth_address, "BOUNDED");
    });

    it("rejects cosigned assembly requests with missing coverage before fetch", async () => {
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.requestAssemble({
          group_bytes_hex: ["5458aa", "5458bb"],
          targets: [
            {
              target_index: 0,
              auth_address: "BOUNDED",
              base_signatures: ["aabb"],
              assembly_receipt: "eeff",
              cosigner_signature: "bbcc",
            },
          ],
        }),
        { message: /not covered/ },
      );
      assert.equal(mockFetch.mock.calls.length, 0);
    });

    it("posts bounded component and assembly requests", async () => {
      queueStatusResponse();
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          request_id: "base-id",
          transactions: ["5458aa"],
          components: [{
            target_index: 0,
            kind: "base",
            auth_address: "BOUNDED",
            base_signatures: ["base-sig"],
            lsig_resources: { program_bytes: 1500, argument_bytes: 1232, max_opcode_cost: 20000 },
            assembly_receipt: "receipt",
            signature_scheme: "aplane.falcon1024.v1",
            path: "spend",
          }],
          mutations: {
            dummies_added: 1,
            original_count: 1,
            final_count: 2,
          },
        }),
      });
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          request_id: "bounded-assembly-id",
          signed_group: ["signed"],
        }),
      });

      const client = new SignerClient("http://localhost:11270");
      const component = await client.requestComponents({
        request_id: "base-id",
        group_bytes_hex: ["5458aa"],
        targets: [{ target_index: 0, kind: "base", auth_address: "BOUNDED" }],
      });
      const assembly = await client.requestAssemble({
        request_id: "bounded-assembly-id",
        group_bytes_hex: ["5458aa"],
        targets: [{
          target_index: 0,
          auth_address: "BOUNDED",
          base_signatures: ["base-sig"],
          assembly_receipt: "receipt",
          cosigner_signature: "cosigner-sig",
        }],
      });

      assert.equal(component.components[0].assembly_receipt, "receipt");
      assert.deepEqual(assembly.signed_group, ["signed"]);
      assert.equal(mockFetch.mock.calls[1][0], "http://localhost:11270/sign/component");
      assert.equal(mockFetch.mock.calls[2][0], "http://localhost:11270/sign/assemble");
    });

    it("refuses a base component without valid planned resources, and a cosigner component with any", async () => {
      // A base component reports what the signer planned for its target, which
      // the SDK gives it when it signs the group's other positions.
      const base = (resources: unknown) => ({
        target_index: 0, kind: "base", auth_address: "BOUNDED", base_signatures: ["base-sig"],
        assembly_receipt: "receipt", signature_scheme: "aplane.falcon1024.v1", path: "spend",
        ...(resources === undefined ? {} : { lsig_resources: resources }),
      });
      const answer = (component: unknown) => {
        mockFetch.mockResolvedValueOnce({
          status: 200, ok: true,
          json: async () => ({ request_id: "base-id", components: [component] }),
        });
      };
      const cases: Array<[string, unknown, RegExp]> = [
        ["none", undefined, /no lsig_resources/],
        ["no program", { argument_bytes: 1232, max_opcode_cost: 20000 }, /LogicSig resources are invalid/],
        ["oversize program", { program_bytes: 16001, argument_bytes: 0, max_opcode_cost: 20000 }, /LogicSig resources are invalid/],
        // The wire-shape check refuses this one first.
        ["a string", { program_bytes: "1500", argument_bytes: 0, max_opcode_cost: 20000 }, /lsig_resources\.program_bytes is not an unsigned integer/],
      ];
      for (const [name, resources, want] of cases) {
        queueStatusResponse();
        answer(base(resources));
        await assert.rejects(
          new SignerClient("http://localhost:11270").requestComponents({
            request_id: "base-id", group_bytes_hex: ["5458aa"],
            targets: [{ target_index: 0, kind: "base", auth_address: "BOUNDED" }],
          }),
          want,
          name,
        );
      }

      // A newer signer's extra field is ignored.
      queueStatusResponse();
      answer(base({ program_bytes: 1500, argument_bytes: 1232, max_opcode_cost: 20000, future_field: 7 }));
      await new SignerClient("http://localhost:11270").requestComponents({
        request_id: "base-id", group_bytes_hex: ["5458aa"],
        targets: [{ target_index: 0, kind: "base", auth_address: "BOUNDED" }],
      });

      answer({
        target_index: 0, kind: "cosigner", signature: "aabb", signature_scheme: KEY_TYPE_WITNESS_FALCON1024,
        lsig_resources: { program_bytes: 1500, argument_bytes: 0, max_opcode_cost: 20000 },
      });
      await assert.rejects(
        new SignerClient("http://localhost:11270").requestComponents({
          request_id: "base-id", group_bytes_hex: ["5458aa"],
          targets: [{ target_index: 0, kind: "cosigner", component_key: "COMPONENT" }],
        }),
        /invalid signature material/,
      );
    });

    it("cancels bounded component approval after timeout", async () => {
      const abortError = new Error("Abort");
      abortError.name = "AbortError";
      queueStatusResponse();
      mockFetch.mockRejectedValueOnce(abortError);
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({ state: "canceled" }),
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.requestComponents({
          request_id: "bounded-cancel-id",
          group_bytes_hex: ["5458aa"],
          targets: [{ target_index: 0, kind: "base", auth_address: "BOUNDED" }],
        }),
        SignerUnavailableError,
      );

      assert.equal(mockFetch.mock.calls[1][0], "http://localhost:11270/sign/component");
      assert.equal(mockFetch.mock.calls[2][0], "http://localhost:11270/sign/cancel");
      assert.equal(
        JSON.parse(mockFetch.mock.calls[2][1].body).request_id,
        "bounded-cancel-id",
      );
    });

    it("classifies bounded endpoint not_found responses", async () => {
      queueStatusResponse();
      mockFetch.mockResolvedValueOnce({
        status: 400,
        ok: false,
        json: async () => ({ error: "key not found", code: "not_found" }),
        text: async () => "key not found",
      });

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.requestComponents({
          request_id: "bounded-not-found",
          group_bytes_hex: ["5458aa"],
          targets: [{ target_index: 0, kind: "base", auth_address: "BOUNDED" }],
        }),
        KeyNotFoundError,
      );
    });

    it("rejects an incomplete bounded component partition before fetch", async () => {
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.requestComponents({
          request_id: "base-id",
          group_bytes_hex: [],
          targets: [{ target_index: 0, kind: "base", auth_address: "BOUNDED" }],
        }),
        /group_bytes_hex is empty/,
      );
      assert.equal(mockFetch.mock.calls.length, 0);
    });

    it("wraps malformed bounded endpoint JSON", async () => {
      queueStatusResponse();
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => {
          throw new SyntaxError("bad json");
        },
      });
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.requestComponents({
          request_id: "base-id",
          group_bytes_hex: ["5458aa"],
          targets: [{ target_index: 0, kind: "base", auth_address: "BOUNDED" }],
        }),
        (error: unknown) => error instanceof SignerError &&
          error.message === "Server returned invalid JSON",
      );
    });

    it("rejects malformed bounded component targets", async () => {
      queueStatusResponse();
      const component = {
        target_index: 0,
        kind: "base",
        auth_address: "BOUNDED",
        base_signatures: ["base"],
        lsig_resources: { program_bytes: 1500, argument_bytes: 1232, max_opcode_cost: 20000 },
        assembly_receipt: "receipt",
        signature_scheme: "aplane.falcon1024.v1",
        path: "spend",
      };
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          request_id: "base-id",
          transactions: ["5458aa"],
          components: [component, component],
        }),
      });
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.requestComponents({
          request_id: "base-id",
          group_bytes_hex: ["5458aa"],
          targets: [{ target_index: 0, kind: "base", auth_address: "BOUNDED" }],
        }),
        /invalid or duplicate target_index/,
      );
    });

  });

  describe("signPreparedCosignedGroup", () => {
    it("plans repeated LogicSig addresses with per-slot args and app metadata", async () => {
      const cosigned = testAddress(31);
      const receiver = testAddress(32);
      const user = new SignerClient("http://localhost:11270");
      const suggestedParams = {
        fee: 1000n,
        minFee: 1000n,
        firstValid: 1n,
        lastValid: 100n,
        genesisHash: new Uint8Array(32),
        genesisID: "testnet-v1",
        flatFee: true,
      };
      const signerKey = {
        address: cosigned,
        publicKeyHex: "",
        keyType: "aplane.falcon1024.v1",
        signingFlow: SIGNING_FLOW_COSIGNED2,
        cosignerComponentKeyType: KEY_TYPE_WITNESS_FALCON1024,
        logicSigResources: {
          spend: { programBytes: 1612, argumentBytes: 1423, maxOpcodeCost: 20000 },
        },
        isGenericLsig: false,
        host: {
          contract: "plain1",
          baseSignatureArgLayout: { count: 1, maxSizes: [1280] },
          rekey: "refused",
          runtimeArgs: [],
          derivedArgs: [],
          argumentLayout: [],
          cosigner: {
            contract: "cosigner2",
            componentKeyType: KEY_TYPE_WITNESS_FALCON1024,
            publicKeyHex: "aabbcc",
            signatureMaxSize: 1423,
            requiredOn: ["spend"],
          },
        },
      };
      (user as any).planRequests = async (requests: any[]) => {
        assert.equal(requests.length, 2);
        assert.deepEqual(requests.map((request) => request.lsig_args), [
          { preimage: "616c706861" },
          { preimage: "62657461" },
        ]);
        assert.deepEqual(requests.map((request) => request.app_call_info), [
          { mode: "raw", method: "first" },
          { mode: "abi", method: "second" },
        ]);
        throw new Error("stop after per-slot plan assertion");
      };

      await assert.rejects(
        signCosignedWithHeldKeys({
          userClient: user,
          // Spends need the cosigner, which is found before the plan.
          cosignerClient: new SignerClient("http://cosigner:11270"),
          preparedGroup: {
            transactions: [
              held({
                transaction: algosdk.makePaymentTxnWithSuggestedParamsFromObject({
                  sender: cosigned, receiver, amount: 1n, suggestedParams,
                }),
                authAddress: cosigned,
                lsigArgs: { preimage: new TextEncoder().encode("alpha") },
                appCallInfo: { mode: "raw", method: "first" },
              }, signerKey),
              held({
                transaction: algosdk.makePaymentTxnWithSuggestedParamsFromObject({
                  sender: cosigned, receiver, amount: 2n, suggestedParams,
                }),
                authAddress: cosigned,
                lsigArgs: { preimage: new TextEncoder().encode("beta") },
                appCallInfo: { mode: "abi", method: "second" },
              }, signerKey),
            ],
          },
        }),
        /stop after per-slot plan assertion/,
      );
    });

    it("skips the cosigner for a listed rekey on a cosigned account", async () => {
      const bounded = testAddress(13);
      const target = testAddress(14);
      const user = new SignerClient("http://localhost:11270");
      const cosigner = new SignerClient("http://cosigner:11270");
      (user as any).planRequests = async (requests: any[]) => ({ transactions: [requests[0].txn_bytes_hex] });
      (user as any).requestComponents = async () => ({
        request_id: "base-id",
        components: [{
          target_index: 0,
          kind: "base",
          auth_address: bounded,
          base_signatures: ["base-sig"],
          lsig_resources: { program_bytes: 1500, argument_bytes: 1232, max_opcode_cost: 20000 },
          assembly_receipt: "receipt",
          signature_scheme: "aplane.falcon1024.v1",
          path: "listed_rekey",
        }],
      });
      (cosigner as any).requestComponents = async () => {
        throw new Error("the cosigner was asked about a listed rekey");
      };
      const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: bounded,
        receiver: bounded,
        amount: 0n,
        rekeyTo: target,
        suggestedParams: {
          fee: 1000n, minFee: 1000n, firstValid: 1n, lastValid: 100n,
          genesisHash: new Uint8Array(32), genesisID: "testnet-v1", flatFee: true,
        },
      });
      (user as any).requestAssemble = async (request: any) => {
        assert.equal(request.targets[0].cosigner_signature, undefined);
        assert.equal(request.targets[0].cosigner_source_request_id, undefined);
        const signature = new Uint8Array(64);
        signature[63] = 1;
        return {
          request_id: "assembly-id",
          signed_group: [bytesToHex(algosdk.encodeMsgpack(new algosdk.SignedTransaction({ txn, sig: signature })))],
        };
      };
      const result = await signCosignedWithHeldKeys({
        userClient: user,
        cosignerClient: cosigner,
        cosignerComponentKey: "COSIGNER_COMPONENT",
        preparedGroup: {
          transactions: [held({
            transaction: txn,
            authAddress: bounded,
          }, {
              address: bounded,
              publicKeyHex: "",
              keyType: "aplane.falcon1024.v1",
              signingFlow: SIGNING_FLOW_COSIGNED2,
              cosignerComponentKeyType: KEY_TYPE_WITNESS_FALCON1024,
              logicSigResources: {
                spend: { programBytes: 5308, argumentBytes: 3358, maxOpcodeCost: 20000 },
                spendingRekey: { programBytes: 5308, argumentBytes: 2846, maxOpcodeCost: 20000 },
                listedRekey: { programBytes: 5308, argumentBytes: 1583, maxOpcodeCost: 20000 },
              },
              isGenericLsig: false,
              host: {
                contract: "bounded2",
                baseSignatureArgLayout: { count: 1, maxSizes: [1280] },
                rekey: "spending_key",
                rekeyList: { contract: "rekey_list1", depth: 4 },
                cosigner: {
                  contract: "cosigner2",
                  componentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                  publicKeyHex: "aabb",
                  signatureMaxSize: 1280,
                  requiredOn: ["spend", "spending_rekey"],
                },
                runtimeArgs: [],
                derivedArgs: [],
                argumentLayout: [],
                bounds: { spendEffects: ["pay"], maxFee: 1000, layer3Policy: "merkle_allowlist" },
              },
            })],
        },
      } as any);
      assert.equal(result.signedGroup.length, 1);
      assert.deepEqual(result.cosignerComponentResponses, []);
    });

    it("skips the cosigner when the component path is outside required_on", async () => {
      const bounded = testAddress(15);
      const target = testAddress(16);
      const user = new SignerClient("http://localhost:11270");
      (user as any).planRequests = async (requests: any[]) => ({ transactions: [requests[0].txn_bytes_hex] });
      (user as any).requestComponents = async () => ({
        request_id: "base-id",
        components: [{
          target_index: 0,
          kind: "base",
          auth_address: bounded,
          base_signatures: ["base-sig"],
          lsig_resources: { program_bytes: 1500, argument_bytes: 1232, max_opcode_cost: 20000 },
          assembly_receipt: "receipt",
          signature_scheme: "aplane.falcon1024.v1",
          path: "spend",
        }],
      });
      const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: bounded,
        receiver: bounded,
        amount: 0n,
        rekeyTo: target,
        suggestedParams: {
          fee: 1000n, minFee: 1000n, firstValid: 1n, lastValid: 100n,
          genesisHash: new Uint8Array(32), genesisID: "testnet-v1", flatFee: true,
        },
      });
      (user as any).requestAssemble = async (request: any) => {
        assert.equal(request.targets[0].cosigner_signature, undefined);
        assert.equal(request.targets[0].cosigner_source_request_id, undefined);
        const signature = new Uint8Array(64);
        signature[63] = 1;
        return {
          request_id: "assembly-id",
          signed_group: [bytesToHex(algosdk.encodeMsgpack(new algosdk.SignedTransaction({ txn, sig: signature })))],
        };
      };
      const result = await signCosignedWithHeldKeys({
        userClient: user,
        cosignerResolver: async () => {
          throw new Error("the cosigner resolver was called for a path outside required_on");
        },
        preparedGroup: {
          transactions: [held({
            transaction: txn,
            authAddress: bounded,
          }, {
              address: bounded,
              publicKeyHex: "",
              keyType: "aplane.falcon1024.v1",
              signingFlow: SIGNING_FLOW_COSIGNED2,
              cosignerComponentKeyType: KEY_TYPE_WITNESS_FALCON1024,
              logicSigResources: {
                spend: { programBytes: 5308, argumentBytes: 1583, maxOpcodeCost: 20000 },
                spendingRekey: { programBytes: 5308, argumentBytes: 2846, maxOpcodeCost: 20000 },
                listedRekey: { programBytes: 5308, argumentBytes: 1583, maxOpcodeCost: 20000 },
              },
              isGenericLsig: false,
              host: {
                contract: "bounded2",
                baseSignatureArgLayout: { count: 1, maxSizes: [1280] },
                rekey: "spending_key",
                rekeyList: { contract: "rekey_list1", depth: 4 },
                cosigner: {
                  contract: "cosigner2",
                  componentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                  publicKeyHex: "aabb",
                  signatureMaxSize: 1280,
                  requiredOn: ["spending_rekey"],
                },
                runtimeArgs: [],
                derivedArgs: [],
                argumentLayout: [],
                bounds: { spendEffects: ["pay"], maxFee: 1000, layer3Policy: "merkle_allowlist" },
              },
            })],
        },
      } as any);
      assert.equal(result.signedGroup.length, 1);
      assert.deepEqual(result.cosignerComponentResponses, []);
    });

    it("asks the cosigner once for the spends of a mixed cosigned group", async () => {
      // A listed rekey (0), two spends under one cosigner key (1, 2) and a
      // primary slot (3). A cosigner signature in another scheme than the
      // account's cosigner key type is refused.
      const listed = testAddress(41);
      const spendA = testAddress(42);
      const spendB = testAddress(43);
      const primary = testAddress(44);
      const receiver = testAddress(45);
      const rekeyTarget = testAddress(46);
      const suggestedParams = {
        fee: 1000n, minFee: 1000n, firstValid: 1n, lastValid: 100n,
        genesisHash: new Uint8Array(32), genesisID: "testnet-v1", flatFee: true,
      };
      const txns = algosdk.assignGroupID([
        algosdk.makePaymentTxnWithSuggestedParamsFromObject({
          sender: listed, receiver: listed, amount: 0n, rekeyTo: rekeyTarget, suggestedParams,
        }),
        algosdk.makePaymentTxnWithSuggestedParamsFromObject({ sender: spendA, receiver, amount: 1000n, suggestedParams }),
        algosdk.makePaymentTxnWithSuggestedParamsFromObject({ sender: spendB, receiver, amount: 2000n, suggestedParams }),
        algosdk.makePaymentTxnWithSuggestedParamsFromObject({ sender: primary, receiver, amount: 3000n, suggestedParams }),
      ]);
      const signature = new Uint8Array(64);
      signature[63] = 1;
      const signedGroup = txns.map((txn) =>
        bytesToHex(algosdk.encodeMsgpack(new algosdk.SignedTransaction({ txn, sig: signature }))));
      const cosignedKey = (address: string) => ({
        address,
        publicKeyHex: "",
        keyType: "aplane.falcon1024.v1",
        signingFlow: SIGNING_FLOW_COSIGNED2,
        cosignerComponentKeyType: KEY_TYPE_WITNESS_FALCON1024,
        logicSigResources: {
          spend: { programBytes: 5308, argumentBytes: 3358, maxOpcodeCost: 20000 },
          spendingRekey: { programBytes: 5308, argumentBytes: 2846, maxOpcodeCost: 20000 },
          listedRekey: { programBytes: 5308, argumentBytes: 1583, maxOpcodeCost: 20000 },
        },
        isGenericLsig: false,
        host: {
          contract: "plain1",
          baseSignatureArgLayout: { count: 1, maxSizes: [1280] },
          rekey: "spending_key",
          rekeyList: { contract: "rekey_list1", depth: 4 },
          cosigner: {
            contract: "cosigner2",
            componentKeyType: KEY_TYPE_WITNESS_FALCON1024,
            publicKeyHex: "aabb",
            signatureMaxSize: 1280,
            requiredOn: ["spend", "spending_rekey"],
          },
          runtimeArgs: [],
          derivedArgs: [],
          argumentLayout: [],
        },
      });
      // The signer reports what it planned for each target, which the SDK gives
      // the target on the later /sign.
      const planned: Record<string, number> = { listed_rekey: 1583, spend: 3358 };
      const base = (index: number, account: string, path: string) => ({
        target_index: index,
        kind: "base",
        auth_address: account,
        base_signatures: ["base-sig"],
        lsig_resources: { program_bytes: 5308, argument_bytes: planned[path], max_opcode_cost: 20000 },
        assembly_receipt: "receipt",
        signature_scheme: "aplane.falcon1024.v1",
        path,
      });

      for (const wrongScheme of [false, true]) {
        const user = new SignerClient("http://localhost:11270");
        const cosigner = new SignerClient("http://cosigner:11270");
        const cosignerRequests: any[] = [];
        let primaryRequests: any[] | undefined;
        let assembly: any;
        (user as any).planRequests = async (requests: any[]) => ({
          transactions: requests.map((request) => request.txn_bytes_hex),
        });
        let baseRequest: any;
        (user as any).requestComponents = async (request: any) => {
          baseRequest = request;
          return {
            request_id: "base-id",
            components: [base(0, listed, "listed_rekey"), base(1, spendA, "spend"), base(2, spendB, "spend")],
          };
        };
        (user as any).signRequests = async (requests: any[]) => {
          primaryRequests = requests;
          return { signed: signedGroup };
        };
        (user as any).requestAssemble = async (request: any) => {
          assembly = request;
          return { request_id: "assembly-id", signed_group: signedGroup };
        };
        (cosigner as any).requestComponents = async (request: any) => {
          cosignerRequests.push(request);
          return {
            request_id: "cosigner-id",
            components: request.targets.map((target: any) => ({
              target_index: target.target_index,
              kind: "cosigner",
              signature: `cosigner-sig-${target.target_index}`,
              signature_scheme: wrongScheme ? "aplane.falcon1024.v1" : KEY_TYPE_WITNESS_FALCON1024,
            })),
          };
        };
        const sign = () => signCosignedWithHeldKeys({
          userClient: user,
          cosignerClient: cosigner,
          cosignerComponentKey: "COSIGNER_COMPONENT",
          preparedGroup: {
            transactions: [
              held({ transaction: txns[0], authAddress: listed, appCallInfo: { mode: "listed" } }, cosignedKey(listed)),
              held({ transaction: txns[1], authAddress: spendA, }, cosignedKey(spendA)),
              held({ transaction: txns[2], authAddress: spendB, }, cosignedKey(spendB)),
              held({
                transaction: txns[3], authAddress: primary, appCallInfo: { mode: "primary" },
              }, { address: primary, publicKeyHex: "", keyType: "native.ed25519", authorizationKind: "ed25519", isGenericLsig: false }),
            ],
          },
        } as any);
        if (wrongScheme) {
          await assert.rejects(sign(), /used scheme/);
          assert.equal(assembly, undefined);
          continue;
        }
        const result = await sign();

        // The user signer's approval shows the primary slot's app call.
        assert.deepEqual(
          baseRequest.contextual_positions.map((position: any) => [position.target_index, position.app_call_info]),
          [[3, { mode: "primary" }]],
        );
        assert.equal(cosignerRequests.length, 1);
        const cosignerRequest = cosignerRequests[0];
        assert.deepEqual(cosignerRequest.targets.map((target: any) => target.target_index), [1, 2]);
        assert.deepEqual(
          [...new Set(cosignerRequest.targets.map((target: any) => target.component_key))],
          ["COSIGNER_COMPONENT"],
        );
        assert.deepEqual(
          Object.fromEntries(cosignerRequest.contextual_positions.map((position: any) =>
            [position.target_index, position.app_call_info])),
          { 0: { mode: "listed" }, 3: { mode: "primary" } },
        );

        assert.equal(primaryRequests?.length, 4);
        for (const [index, argumentBytes] of [[0, 1583], [1, 3358], [2, 3358]]) {
          assert.equal(primaryRequests?.[index].auth_address, undefined);
          assert.equal(primaryRequests?.[index].lsig_resources.argument_bytes, argumentBytes);
        }
        assert.equal(primaryRequests?.[3].auth_address, primary);
        assert.deepEqual(primaryRequests?.[3].app_call_info, { mode: "primary" });

        const byIndex = new Map(assembly.targets.map((target: any) => [target.target_index, target]));
        assert.deepEqual([...byIndex.keys()].sort(), [0, 1, 2]);
        assert.equal((byIndex.get(0) as any).cosigner_signature, undefined);
        for (const index of [1, 2]) {
          assert.equal((byIndex.get(index) as any).cosigner_signature, `cosigner-sig-${index}`);
          assert.equal((byIndex.get(index) as any).cosigner_source_request_id, "cosigner-id");
        }
        assert.deepEqual(assembly.passthrough.map((item: any) => item.target_index), [3]);
        assert.equal(result.signedGroup.length, 4);
        assert.equal(result.cosignerComponentResponses.length, 1);
      }
    });

    it("routes prepared cosigned groups through the user-first flow", async () => {
      const bounded = testAddress(11);
      const receiver = testAddress(12);
      const user = new SignerClient("http://localhost:11270");
      const cosigner = new SignerClient("http://cosigner:11270");
      let plannedTransactions: string[] | undefined;
      let plannedMutations: any;
      let baseComponentCalls = 0;

      // The real planRequests runs, so the plan is checked against the
      // requests where every caller's plan is checked.
      (user as any).fetch = async (path: string, init: any) => {
        assert.equal(path, "/plan");
        const requests = JSON.parse(init.body).requests;
        return {
          status: 200,
          ok: true,
          json: async () => ({
            transactions: plannedTransactions ?? [requests[0].txn_bytes_hex],
            mutations: plannedMutations,
          }),
        };
      };
      (user as any).requestComponents = async (request: any) => {
        baseComponentCalls += 1;
        assert.equal(request.targets[0].auth_address, bounded);
        return {
          request_id: "base-id",
          components: [{
            target_index: 0,
            kind: "base",
            auth_address: bounded,
            base_signatures: ["base-sig"],
            runtime_args: { proof: "aabb" },
            lsig_resources: { program_bytes: 1500, argument_bytes: 1232, max_opcode_cost: 20000 },
            assembly_receipt: "receipt",
            signature_scheme: "aplane.falcon1024.v1",
            path: "spend",
          }],
          mutations: plannedMutations,
        };
      };
      (cosigner as any).requestComponents = async (request: any) => {
        assert.equal(request.targets[0].component_key, "COSIGNER_COMPONENT");
        assert.deepEqual(request.targets[0].app_call_info, { mode: "raw" });
        assert.deepEqual(request.targets.map((target: any) => target.target_index), [0]);
        assert.equal(request.group_bytes_hex.length, 1);
        return {
          request_id: "cosigner-id",
          components: [{
            target_index: 0,
            kind: "cosigner",
            signature: "cosigner-sig",
            signature_scheme: KEY_TYPE_WITNESS_FALCON1024,
          }],
        };
      };
      (user as any).signRequests = async () => {
        throw new Error("all-bounded path must not call /sign");
      };
      let assembledTxn: algosdk.Transaction;
      const signedTxnHex = (txn: algosdk.Transaction): string => {
        const signature = new Uint8Array(64);
        signature[63] = 1;
        return bytesToHex(algosdk.encodeMsgpack(
          new algosdk.SignedTransaction({ txn, sig: signature }),
        ));
      };
      (user as any).requestAssemble = async (request: any) => {
        assert.deepEqual(request.targets[0].base_signatures, ["base-sig"]);
        assert.equal(request.targets[0].assembly_receipt, "receipt");
        assert.equal(request.targets[0].cosigner_signature, "cosigner-sig");
        return { request_id: "assembly-id", signed_group: [signedTxnHex(assembledTxn)] };
      };

      const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: bounded,
        receiver,
        amount: 1000n,
        suggestedParams: {
          fee: 1000n,
          minFee: 1000n,
          firstValid: 1n,
          lastValid: 100n,
          genesisHash: new Uint8Array(32),
          genesisID: "testnet-v1",
          flatFee: true,
        },
      });
      const options = {
        userClient: user,
        cosignerClient: cosigner,
        cosignerComponentKey: "COSIGNER_COMPONENT",
        preparedGroup: {
          transactions: [held({
            transaction: txn,
            authAddress: bounded,
            appCallInfo: { mode: "raw" },
          }, {
              address: bounded,
              publicKeyHex: "",
              keyType: "aplane.falcon1024.v1",
              signingFlow: SIGNING_FLOW_COSIGNED2,
              cosignerComponentKeyType: KEY_TYPE_WITNESS_FALCON1024,
              logicSigResources: {
                spend: { programBytes: 5308, argumentBytes: 3358, maxOpcodeCost: 20000 },
              },
              isGenericLsig: false,
              host: {
                contract: "bounded2",
                baseSignatureArgLayout: { count: 1, maxSizes: [1280] },
                rekey: "refused",
                cosigner: {
                  contract: "cosigner2",
                  componentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                  publicKeyHex: "aabb",
                  signatureMaxSize: 1280,
                  requiredOn: ["spend"],
                },
                runtimeArgs: [],
                derivedArgs: [],
                argumentLayout: [],
                bounds: { spendEffects: ["pay"], maxFee: 1000, layer3Policy: "merkle_allowlist" },
              },
            })],
        },
      };
      const fabricatedFirst = algosdk.decodeUnsignedTransaction(txn.toByte());
      const fabricatedSecond = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: bounded,
        receiver,
        amount: 2n,
        suggestedParams: {
          fee: 1000n,
          minFee: 1000n,
          firstValid: 1n,
          lastValid: 100n,
          genesisHash: new Uint8Array(32),
          genesisID: "testnet-v1",
          flatFee: true,
        },
      });
      fabricatedFirst.group = new Uint8Array(32).fill(0x44);
      fabricatedSecond.group = new Uint8Array(32).fill(0x44);
      plannedTransactions = [
        encodeTransaction(fabricatedFirst),
        encodeTransaction(fabricatedSecond),
      ];
      plannedMutations = {
        dummies_added: 1,
        group_id_changed: true,
        fees_modified: [],
        total_fees_delta: 0,
        original_count: 1,
        final_count: 2,
      };
      await assert.rejects(
        signCosignedWithHeldKeys(options),
        /verify signer plan: returned transaction 1 does not carry the canonical group ID/,
      );

      const changedPlanTxn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: bounded,
        receiver,
        amount: 2000n,
        suggestedParams: {
          fee: 1000n,
          minFee: 1000n,
          firstValid: 1n,
          lastValid: 100n,
          genesisHash: new Uint8Array(32),
          genesisID: "testnet-v1",
          flatFee: true,
        },
      });
      plannedTransactions = [encodeTransaction(changedPlanTxn)];
      plannedMutations = undefined;
      await assert.rejects(
        signCosignedWithHeldKeys(options),
        /changed unreported fields/,
      );

      const inflatedFeeTxn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: bounded,
        receiver,
        amount: 1000n,
        suggestedParams: {
          fee: 2000n,
          minFee: 1000n,
          firstValid: 1n,
          lastValid: 100n,
          genesisHash: new Uint8Array(32),
          genesisID: "testnet-v1",
          flatFee: true,
        },
      });
      plannedTransactions = [encodeTransaction(inflatedFeeTxn)];
      plannedMutations = {
        dummies_added: 0,
        group_id_changed: false,
        fees_modified: [0],
        total_fees_delta: 1000,
        original_count: 1,
        final_count: 1,
      };
      const callsBeforeInflatedFee = baseComponentCalls;
      await assert.rejects(
        signCosignedWithHeldKeys(options),
        /exceeds advertised max_fee/,
      );
      assert.equal(baseComponentCalls, callsBeforeInflatedFee);

      const badDummy = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: bounded,
        receiver: bounded,
        amount: 1n,
        note: new Uint8Array([0]),
        suggestedParams: {
          fee: 0n,
          minFee: 1000n,
          firstValid: 1n,
          lastValid: 100n,
          genesisHash: new Uint8Array(32),
          genesisID: "testnet-v1",
          flatFee: true,
        },
      });
      const badDummyGroup = [
        algosdk.decodeUnsignedTransaction(txn.toByte()),
        badDummy,
      ];
      algosdk.assignGroupID(badDummyGroup);
      plannedTransactions = badDummyGroup.map((item) => encodeTransaction(item));
      plannedMutations = {
        dummies_added: 1,
        group_id_changed: true,
        fees_modified: [],
        total_fees_delta: 0,
        original_count: 1,
        final_count: 2,
      };
      await assert.rejects(
        signCosignedWithHeldKeys(options),
        /appended transaction 1 is not the canonical resource dummy/,
      );
      plannedTransactions = undefined;
      plannedMutations = undefined;

      assembledTxn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: bounded,
        receiver,
        amount: 2000n,
        suggestedParams: {
          fee: 1000n,
          minFee: 1000n,
          firstValid: 1n,
          lastValid: 100n,
          genesisHash: new Uint8Array(32),
          genesisID: "testnet-v1",
          flatFee: true,
        },
      });
      await assert.rejects(
        signCosignedWithHeldKeys(options),
        /does not match the submitted canonical bytes/,
      );

      assembledTxn = txn;
      const result = await signCosignedWithHeldKeys(options);

      assert.deepEqual(result.signedGroup.map(bytesToHex), [signedTxnHex(txn)]);
      assert.ok(result.boundedComponentResponse);
      assert.ok(result.boundedAssemblyResponse);
    });

    it("requires the bounded LogicSig resources of the prepared transaction's path", async () => {
      const bounded = testAddress(41);
      const receiver = testAddress(42);
      const rekeyTo = testAddress(43);
      const suggestedParams = {
        fee: 1000n,
        minFee: 1000n,
        firstValid: 1n,
        lastValid: 100n,
        genesisHash: new Uint8Array(32),
        genesisID: "testnet-v1",
        flatFee: true,
      };
      const profiles = {
        spend: { programBytes: 1001, argumentBytes: 101, maxOpcodeCost: 10001 },
        spendingRekey: { programBytes: 2002, argumentBytes: 202, maxOpcodeCost: 20002 },
        listedRekey: { programBytes: 1001, argumentBytes: 1583, maxOpcodeCost: 20003 },
      };
      const unavailable = /rekey authorization metadata is unavailable/;
      const cases: Array<{
        name: string;
        rekeySetting: string;
        rekeyList?: boolean;
        rekey: boolean;
        // published replaces the key's resource profile.
        published?: Partial<typeof profiles>;
        error?: RegExp;
      }> = [
        // Only these addresses: the signer checks the target and adds the proof.
        { name: "listed rekey", rekeySetting: "refused", rekeyList: true, rekey: true },
        { name: "spend on a list account", rekeySetting: "refused", rekeyList: true, rekey: false },
        { name: "spend on a refused account", rekeySetting: "refused", rekey: false },
        { name: "spend", rekeySetting: "spending_key", rekey: false },
        { name: "spending rekey", rekeySetting: "spending_key", rekey: true },
        // The path's own resources, not another's, must be published.
        {
          name: "listed rekey without its resources", rekeySetting: "refused", rekeyList: true, rekey: true,
          published: { spend: profiles.spend, spendingRekey: profiles.spendingRekey }, error: /LogicSig resources are unavailable/,
        },
        {
          name: "spending rekey without its resources", rekeySetting: "spending_key", rekey: true,
          published: { spend: profiles.spend, listedRekey: profiles.listedRekey }, error: /LogicSig resources are unavailable/,
        },
        // Only spending_key authorizes a rekey without a list. refused says so;
        // a missing setting and any other value (such as the removed admin_key
        // authorization) are unavailable metadata.
        { name: "refused rekey", rekeySetting: "refused", rekey: true, error: /the account refuses rekeys/ },
        { name: "missing rekey setting", rekeySetting: "", rekey: true, error: unavailable },
        { name: "unknown rekey setting", rekeySetting: "admin_key", rekey: true, error: unavailable },
      ];

      for (const item of cases) {
        const user = new SignerClient("http://localhost:11270");
        const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
          sender: bounded,
          receiver: item.rekey ? bounded : receiver,
          amount: item.rekey ? 0n : 1n,
          suggestedParams,
          ...(item.rekey ? { rekeyTo } : {}),
        });
        (user as any).planRequests = async (requests: any[]) => ({
          transactions: [requests[0].txn_bytes_hex],
        });
        (user as any).requestComponents = async (_request: any) => ({
          request_id: `component-${item.name}`,
          components: [{
            target_index: 0,
            kind: "base",
            auth_address: bounded,
            base_signatures: ["base-sig"],
            lsig_resources: { program_bytes: 1500, argument_bytes: 1232, max_opcode_cost: 20000 },
            assembly_receipt: "receipt",
            signature_scheme: "aplane.falcon1024.v1",
            path: "spend",
          }],
        });

        await assert.rejects(
          signCosignedWithHeldKeys({
            userClient: user,
            cosignerResolver: async () => {
              throw new Error(`observed ${item.name}`);
            },
            preparedGroup: {
              transactions: [held({
                transaction: txn,
                authAddress: bounded,
              }, {
                  address: bounded,
                  publicKeyHex: "",
                  keyType: "aplane.falcon1024.v1",
                  signingFlow: SIGNING_FLOW_COSIGNED2,
                  cosignerComponentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                  logicSigResources: item.published ?? profiles,
                  isGenericLsig: false,
                  host: {
                    contract: "bounded2",
                    baseSignatureArgLayout: { count: 1, maxSizes: [1423] },
                    rekey: item.rekeySetting,
                    rekeyList: item.rekeyList ? { contract: "rekey_list1", depth: 4 } : undefined,
                    cosigner: {
                      contract: "cosigner2",
                      componentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                      publicKeyHex: "aabb",
                      signatureMaxSize: 1423,
                      requiredOn: ["spend", "spending_rekey"],
                    },
                    runtimeArgs: [],
                    derivedArgs: [],
                    argumentLayout: [],
                    bounds: { spendEffects: ["pay"], maxFee: 1000, layer3Policy: "fixed_allowlist" },
                  },
                })],
            },
          }),
          item.error ?? new RegExp(`observed ${item.name}`),
        );
      }
    });

    it("names the position of a held primary that carries a size hint", async () => {
      const account = testAddress(41);
      await assert.rejects(
        signCosignedWithHeldKeys({
          userClient: new SignerClient("http://localhost:11270"),
          preparedGroup: {
            transactions: [
              held({
                transaction: algosdk.makePaymentTxnWithSuggestedParamsFromObject({
                  sender: account,
                  receiver: testAddress(42),
                  amount: 1n,
                  suggestedParams: {
                    fee: 1000n,
                    minFee: 1000n,
                    firstValid: 1n,
                    lastValid: 100n,
                    genesisHash: new Uint8Array(32),
                    genesisID: "testnet-v1",
                    flatFee: true,
                  },
                }),
                authAddress: account,
                pqScheme: "f1",
              }, {
                  address: account,
                  publicKeyHex: "",
                  keyType: "native.falcon1024",
                  isGenericLsig: false,
                }),
            ],
          },
        }),
        /prepared transaction 0: pqScheme is allowed only for foreign transactions/,
      );
    });

    it("refuses cosigner1 as an unknown signing flow before any request", async () => {
      const account = testAddress(41);
      const user = new SignerClient("http://localhost:11270");
      const suggestedParams = {
        fee: 1000n,
        minFee: 1000n,
        firstValid: 1n,
        lastValid: 100n,
        genesisHash: new Uint8Array(32),
        genesisID: "testnet-v1",
        flatFee: true,
      };
      await assert.rejects(
        signCosignedWithHeldKeys({
          userClient: user,
          preparedGroup: {
            transactions: [
              held({
                transaction: algosdk.makePaymentTxnWithSuggestedParamsFromObject({
                  sender: account, receiver: testAddress(42), amount: 1n, suggestedParams,
                }),
                authAddress: account,
              }, {
                  address: account,
                  publicKeyHex: "",
                  keyType: "aplane.falcon1024-cosigner1024.v1",
                  signingFlow: "cosigner1",
                  cosignerComponentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                  logicSigResources: {
                    spend: { programBytes: 1612, argumentBytes: 1423, maxOpcodeCost: 20000 },
                  },
                  isGenericLsig: false,
                }),
            ],
          },
        }),
        /signing flow "cosigner1", which this SDK does not support/,
      );
      assert.equal(mockFetch.mock.calls.length, 0);
    });

    it("verifies bounded primary passthrough transaction identity", async () => {
      const bounded = testAddress(21);
      const primary = testAddress(22);
      const receiver = testAddress(23);
      const user = new SignerClient("http://localhost:11270");
      const cosigner = new SignerClient("http://cosigner:11270");
      const suggestedParams = {
        fee: 1000n,
        minFee: 1000n,
        firstValid: 1n,
        lastValid: 100n,
        genesisHash: new Uint8Array(32),
        genesisID: "testnet-v1",
        flatFee: true,
      };
      const boundedTxn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: bounded,
        receiver,
        amount: 1000n,
        suggestedParams,
      });
      const primaryTxn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: primary,
        receiver,
        amount: 2000n,
        suggestedParams,
      });
      const wrongPrimaryTxn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: primary,
        receiver,
        amount: 3000n,
        suggestedParams,
      });
      const signedTxnHex = (txn: algosdk.Transaction): string => {
        const logicSig = new algosdk.LogicSigAccount(
          new Uint8Array([0x03, 0x31, 0x20, 0x32, 0x03, 0x12]),
        );
        return bytesToHex(algosdk.signLogicSigTransactionObject(txn, logicSig).blob);
      };
      let plannedGroup: algosdk.Transaction[] = [];

      (user as any).planRequests = async (requests: any[]) => {
        const planned = requests.map((entry: any) =>
          algosdk.decodeUnsignedTransaction(hexToBytes(entry.txn_bytes_hex).slice(2))
        );
        algosdk.assignGroupID(planned);
        plannedGroup = planned;
        return {
          transactions: planned.map((item: algosdk.Transaction) => encodeTransaction(item)),
          mutations: {
            dummiesAdded: 0,
            groupIdChanged: true,
            feesModified: [],
            totalFeesDelta: 0,
            originalCount: planned.length,
            finalCount: planned.length,
          },
        };
      };
      (user as any).requestComponents = async (_request: any) => ({
          request_id: "base-id",
          components: [{
            target_index: 0,
            kind: "base",
            auth_address: bounded,
            base_signatures: ["base-sig"],
            lsig_resources: { program_bytes: 1500, argument_bytes: 1232, max_opcode_cost: 20000 },
            assembly_receipt: "receipt",
            signature_scheme: "aplane.falcon1024.v1",
            path: "spend",
          }],
        });
      (cosigner as any).requestComponents = async () => ({
        request_id: "cosigner-id",
        components: [{
          target_index: 0,
          kind: "cosigner",
          signature: "cosigner-sig",
          signature_scheme: KEY_TYPE_WITNESS_FALCON1024,
        }],
      });
      let useWrongPrimary = true;
      (user as any).signRequests = async () => {
        const primarySignedTxn = algosdk.decodeUnsignedTransaction(
          (useWrongPrimary ? wrongPrimaryTxn : plannedGroup[1]).toByte(),
        );
        primarySignedTxn.group = plannedGroup[1].group;
        return { signed: ["", signedTxnHex(primarySignedTxn)] };
      };
      (user as any).requestAssemble = async () => ({
        request_id: "assembly-id",
        signed_group: plannedGroup.map(signedTxnHex),
      });

      const options = {
        userClient: user,
        cosignerClient: cosigner,
        cosignerComponentKey: "COSIGNER_COMPONENT",
        preparedGroup: {
          transactions: [
            held({
              transaction: boundedTxn,
              authAddress: bounded,
            }, {
                address: bounded,
                publicKeyHex: "",
                keyType: "aplane.falcon1024.v1",
                signingFlow: SIGNING_FLOW_COSIGNED2,
                cosignerComponentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                logicSigResources: {
                  spend: { programBytes: 5308, argumentBytes: 3358, maxOpcodeCost: 20000 },
                },
                isGenericLsig: false,
                host: {
                  contract: "bounded2",
                  baseSignatureArgLayout: { count: 1, maxSizes: [1280] },
                  rekey: "refused",
                  cosigner: {
                    contract: "cosigner2",
                    componentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                    publicKeyHex: "aabb",
                    signatureMaxSize: 1280,
                    requiredOn: ["spend"],
                  },
                  runtimeArgs: [],
                  derivedArgs: [],
                  argumentLayout: [],
                  bounds: { spendEffects: ["pay"], maxFee: 1000, layer3Policy: "" },
                },
              }),
            held({
              transaction: primaryTxn,
              authAddress: primary,
            }, {
                address: primary,
                publicKeyHex: "",
                keyType: "aplane.falcon1024.v1",
                signingFlow: "",
                isGenericLsig: false,
              }),
          ],
        },
      };
      await assert.rejects(
        signCosignedWithHeldKeys(options),
        /primary passthrough 1 does not match/,
      );
      useWrongPrimary = false;
      const result = await signCosignedWithHeldKeys(options);
      assert.equal(result.signedGroup.length, 2);
    });

    // A non-cosigned position the signer holds is sent as the signer's own:
    // in sign mode on /plan, and as a contextual position with auth_address
    // on /sign/component. The signer sizes it and can charge it; no hint is
    // sent. Here the plan puts the group's authorization charge on the held
    // primary, which the SDK must accept and sign.
    for (const rejectSign of [false, true]) {
    it(`sends a held native-PQ primary slot as the signer's own in bounded-cosigner groups${rejectSign ? " (user-first when /sign rejects)" : " (user-first order)"}`, async () => {
      const events: string[] = [];
      const bounded = testAddress(31);
      const nativePq = testAddress(32);
      const receiver = testAddress(33);
      const user = new SignerClient("http://localhost:11270");
      const cosigner = new SignerClient("http://cosigner:11270");
      const suggestedParams = {
        fee: 1000n,
        minFee: 1000n,
        firstValid: 1n,
        lastValid: 100n,
        genesisHash: new Uint8Array(32),
        genesisID: "testnet-v1",
        flatFee: true,
      };
      const boundedTxn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: bounded, receiver, amount: 1000n, suggestedParams,
      });
      const nativeTxn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: nativePq, receiver, amount: 2000n, suggestedParams,
      });
      const signedTxnHex = (txn: algosdk.Transaction): string => {
        const logicSig = new algosdk.LogicSigAccount(
          new Uint8Array([0x03, 0x31, 0x20, 0x32, 0x03, 0x12]),
        );
        return bytesToHex(algosdk.signLogicSigTransactionObject(txn, logicSig).blob);
      };
      let plannedGroup: algosdk.Transaction[] = [];
      let primaryRequest: any;

      (user as any).planRequests = async (requests: any[]) => {
        primaryRequest = requests[1];
        const planned = requests.map((entry: any) =>
          algosdk.decodeUnsignedTransaction(hexToBytes(entry.txn_bytes_hex).slice(2))
        );
        // The bounded target stays at its 1000 fee ceiling; the held primary
        // carries the charge.
        planned[1].fee += 2000n;
        algosdk.assignGroupID(planned);
        plannedGroup = planned;
        return {
          transactions: planned.map((item: algosdk.Transaction) => encodeTransaction(item)),
          mutations: {
            dummiesAdded: 0,
            groupIdChanged: true,
            feesModified: [1],
            totalFeesDelta: 2000,
            originalCount: planned.length,
            finalCount: planned.length,
          },
        };
      };
      (user as any).requestComponents = async (request: any) => {
        events.push("base");
        assert.deepEqual(
          request.group_bytes_hex,
          plannedGroup.map((item) => encodeTransaction(item)),
        );
        assert.equal(request.targets.length, 1);
        assert.equal(request.contextual_positions.length, 1);
        // The held position names its account and carries no size hint.
        assert.equal(request.contextual_positions[0].auth_address, nativePq);
        assert.equal(request.contextual_positions[0].pq_scheme, undefined);
        assert.equal(request.contextual_positions[0].lsig_resources, undefined);
        return {
          request_id: "base-id",
          components: [{
            target_index: 0,
            kind: "base",
            auth_address: bounded,
            base_signatures: ["base-sig"],
            lsig_resources: { program_bytes: 1500, argument_bytes: 1232, max_opcode_cost: 20000 },
            assembly_receipt: "receipt",
            signature_scheme: "aplane.falcon1024.v1",
            path: "spend",
          }],
        };
      };
      (cosigner as any).requestComponents = async () => {
        events.push("cosigner");
        return {
          request_id: "cosigner-id",
          components: [{
            target_index: 0,
            kind: "cosigner",
            signature: "cosigner-sig",
            signature_scheme: KEY_TYPE_WITNESS_FALCON1024,
          }],
        };
      };
      (user as any).signRequests = async () => {
        events.push("sign");
        if (rejectSign) {
          throw new SignerError("rejected by signer policy");
        }
        return { signed: ["", signedTxnHex(plannedGroup[1])] };
      };
      (user as any).requestAssemble = async () => {
        events.push("assemble");
        return {
          request_id: "assembly-id",
          signed_group: plannedGroup.map(signedTxnHex),
        };
      };

      const run = () => signCosignedWithHeldKeys({
        userClient: user,
        cosignerClient: cosigner,
        cosignerComponentKey: "COSIGNER_COMPONENT",
        preparedGroup: {
          transactions: [
            held({
              transaction: boundedTxn,
              authAddress: bounded,
            }, {
                address: bounded,
                publicKeyHex: "",
                keyType: "aplane.falcon1024.v1",
                authorizationKind: "logic_sig",
                signingFlow: SIGNING_FLOW_COSIGNED2,
                cosignerComponentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                isGenericLsig: false,
                logicSigResources: {
                  spend: { programBytes: 5308, argumentBytes: 3358, maxOpcodeCost: 20000 },
                },
                host: {
                  contract: "bounded2",
                  baseSignatureArgLayout: { count: 1, maxSizes: [1280] },
                  rekey: "refused",
                  cosigner: {
                    contract: "cosigner2",
                    componentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                    publicKeyHex: "aabb",
                    signatureMaxSize: 1280,
                    requiredOn: ["spend"],
                  },
                  runtimeArgs: [],
                  derivedArgs: [],
                  argumentLayout: [],
                  bounds: { spendEffects: ["pay"], maxFee: 1000, layer3Policy: "" },
                },
              }),
            held({
              transaction: nativeTxn,
              authAddress: nativePq,
            }, {
                address: nativePq,
                publicKeyHex: "",
                keyType: "native.falcon1024",
                authorizationKind: "native_pq",
                isGenericLsig: false,
              }),
          ],
        },
      } as any);
      if (rejectSign) {
        await assert.rejects(run(), /rejected by signer policy/);
        assert.deepEqual(events, ["base", "sign"]);
        return;
      }
      const result = await run();
      assert.deepEqual(events, ["base", "sign", "cosigner", "assemble"]);
      // The result carries what the plan added, so the caller can read the
      // fee the signer charged.
      assert.equal(result.planMutations?.totalFeesDelta, 2000);
      assert.deepEqual(result.planMutations?.feesModified, [1]);
      // Sign mode on /plan, with no size hint.
      assert.equal(primaryRequest.auth_address, nativePq);
      assert.equal(primaryRequest.pq_scheme, undefined);
      assert.equal(primaryRequest.lsig_resources, undefined);
    });
    }

    it("rejects prepared groups whose keys require an unsupported signing flow", async () => {
      const cosigned = testAddress(1);
      const receiver = testAddress(2);
      const user = new SignerClient("http://localhost:11270");

      const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: cosigned,
        receiver,
        amount: 1000n,
        suggestedParams: {
          fee: 1000n,
          minFee: 1000n,
          firstValid: 1n,
          lastValid: 100n,
          genesisHash: new Uint8Array(32),
          genesisID: "testnet-v1",
          flatFee: true,
        },
      });

      await assert.rejects(
        signCosignedWithHeldKeys({
          userClient: user,
          preparedGroup: {
            transactions: [
              held({
                transaction: txn,
                authAddress: cosigned,
              }, {
                  address: cosigned,
                  publicKeyHex: "",
                  keyType: "aplane.future-cosigned.v1",
                  signingFlow: "cosigner2",
                  logicSigResources: {
                    spend: { programBytes: 1612, argumentBytes: 1423, maxOpcodeCost: 20000 },
                  },
                  isGenericLsig: false,
                }),
            ],
          },
        }),
        /signing flow "cosigner2"/,
      );
    });

    it("rejects a cosigned account missing host cosigner required_on", async () => {
      const cosigned = testAddress(1);
      const receiver = testAddress(2);
      const user = new SignerClient("http://localhost:11270");
      const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: cosigned,
        receiver,
        amount: 1000n,
        suggestedParams: {
          fee: 1000n,
          minFee: 1000n,
          firstValid: 1n,
          lastValid: 100n,
          genesisHash: new Uint8Array(32),
          genesisID: "testnet-v1",
          flatFee: true,
        },
      });

      await assert.rejects(
        signCosignedWithHeldKeys({
          userClient: user,
          preparedGroup: {
            transactions: [
              held({
                transaction: txn,
                authAddress: cosigned,
              }, {
                address: cosigned,
                publicKeyHex: "",
                keyType: "aplane.falcon1024.v1",
                signingFlow: SIGNING_FLOW_COSIGNED2,
                cosignerComponentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                logicSigResources: {
                  spend: { programBytes: 1612, argumentBytes: 1423, maxOpcodeCost: 20000 },
                },
                host: {
                  contract: "plain1",
                  baseSignatureArgLayout: { count: 1, maxSizes: [1280] },
                  rekey: "refused",
                  runtimeArgs: [],
                  derivedArgs: [],
                  argumentLayout: [],
                  cosigner: {
                    contract: "cosigner2",
                    componentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                    publicKeyHex: "aabb",
                  },
                },
                isGenericLsig: false,
              }),
            ],
          },
        }),
        /host cosigner required_on metadata is required/,
      );
    });

    it("signs a rekey-only spend as a primary passthrough in a mixed cosigned group", async () => {
      const corridor = testAddress(31);
      const rekeyOnly = testAddress(32);
      const receiver = testAddress(33);
      const user = new SignerClient("http://localhost:11270");
      const cosigner = new SignerClient("http://localhost:11271");
      const sp = {
        fee: 1000n, minFee: 1000n, firstValid: 1n, lastValid: 100n,
        genesisHash: new Uint8Array(32), genesisID: "testnet-v1", flatFee: true,
      };
      const corridorTxn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: corridor, receiver, amount: 1000n, suggestedParams: sp,
      });
      const rekeyOnlyTxn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: rekeyOnly, receiver, amount: 2000n, suggestedParams: sp,
      });
      const plannedGroup = algosdk.assignGroupID([corridorTxn, rekeyOnlyTxn]);
      const signedHex = (t: algosdk.Transaction) =>
        bytesToHex(algosdk.encodeMsgpack(new algosdk.SignedTransaction({
          txn: t,
          lsig: new algosdk.LogicSigAccount(new Uint8Array([0x06, 0x81, 0x01])).lsig,
        })));

      let componentTargets: number[] = [];
      let signPositions: number[] = [];
      let assembleTargets: number[] = [];
      let assemblePassthrough: number[] = [];

      (user as any).planRequests = async () => ({
        transactions: plannedGroup.map((item) => encodeTransaction(item)),
      });
      (user as any).requestComponents = async (request: any) => {
        componentTargets = request.targets.map((t: any) => t.target_index);
        return {
          request_id: "base-id",
          components: [{
            target_index: 0, kind: "base", auth_address: corridor,
            base_signatures: ["base-sig"], lsig_resources: { program_bytes: 1500, argument_bytes: 1232, max_opcode_cost: 20000 }, assembly_receipt: "receipt",
            signature_scheme: "aplane.falcon1024.v1", path: "spend",
          }],
        };
      };
      (cosigner as any).requestComponents = async () => ({
        request_id: "cosigner-id",
        components: [{
          target_index: 0, kind: "cosigner", signature: "cosigner-sig",
          signature_scheme: KEY_TYPE_WITNESS_FALCON1024,
        }],
      });
      (user as any).signRequests = async (requests: any[]) => {
        signPositions = requests.map((r, i) => (r.auth_address ? i : -1)).filter((i) => i >= 0);
        return { signed: ["", signedHex(plannedGroup[1])] };
      };
      (user as any).requestAssemble = async (request: any) => {
        assembleTargets = request.targets.map((t: any) => t.target_index);
        assemblePassthrough = (request.passthrough ?? []).map((p: any) => p.target_index);
        return { request_id: "assembly-id", signed_group: plannedGroup.map(signedHex) };
      };

      const result = await signCosignedWithHeldKeys({
        userClient: user,
        cosignerClient: cosigner,
        cosignerComponentKey: "COSIGNER_COMPONENT",
        preparedGroup: {
          transactions: [
            held({ transaction: corridorTxn, authAddress: corridor }, {
              address: corridor, publicKeyHex: "", keyType: "aplane.falcon1024.v1",
              signingFlow: SIGNING_FLOW_COSIGNED2, cosignerComponentKeyType: KEY_TYPE_WITNESS_FALCON1024,
              isGenericLsig: false,
              logicSigResources: { spend: { programBytes: 5308, argumentBytes: 3358, maxOpcodeCost: 20000 } },
              host: {
                contract: "bounded2", baseSignatureArgLayout: { count: 1, maxSizes: [1280] },
                rekey: "refused", runtimeArgs: [], derivedArgs: [], argumentLayout: [],
                bounds: { spendEffects: ["pay"], maxFee: 1000, layer3Policy: "merkle_allowlist" },
                cosigner: {
                  contract: "cosigner2", componentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                  publicKeyHex: "aabb", requiredOn: ["spend"],
                },
              },
            }),
            held({ transaction: rekeyOnlyTxn, authAddress: rekeyOnly }, {
              address: rekeyOnly, publicKeyHex: "", keyType: "aplane.falcon1024.v1",
              signingFlow: SIGNING_FLOW_COSIGNED2, cosignerComponentKeyType: KEY_TYPE_WITNESS_FALCON1024,
              isGenericLsig: false,
              logicSigResources: { spend: { programBytes: 5240, argumentBytes: 1423, maxOpcodeCost: 20000 } },
              host: {
                contract: "bounded2", baseSignatureArgLayout: { count: 1, maxSizes: [1280] },
                rekey: "spending_key", runtimeArgs: [], derivedArgs: [], argumentLayout: [],
                bounds: { spendEffects: ["pay"], maxFee: 1000, layer3Policy: "fixed_allowlist" },
                cosigner: {
                  contract: "cosigner2", componentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                  publicKeyHex: "aabb", requiredOn: ["spending_rekey"],
                },
              },
            }),
          ],
        },
      } as any);
      assert.equal(result.signedGroup.length, 2);
      assert.deepEqual(componentTargets, [0]);
      assert.deepEqual(signPositions, [1]);
      assert.deepEqual(assembleTargets, [0]);
      assert.deepEqual(assemblePassthrough, [1]);
    });

    it("signs every transaction of a cosigned sender as a target", async () => {
      // A Corridor-style account's spend and listed rekey in one group: the
      // spend's cosigner signature reaches the account's whole group, so the
      // signer takes its transactions only together. The cosigner is asked
      // about the spend alone, and nothing goes to /sign.
      const corridor = testAddress(38);
      const receiver = testAddress(39);
      const user = new SignerClient("http://localhost:11270");
      const cosigner = new SignerClient("http://localhost:11271");
      const sp = {
        fee: 1000n, minFee: 1000n, firstValid: 1n, lastValid: 100n,
        genesisHash: new Uint8Array(32), genesisID: "testnet-v1", flatFee: true,
      };
      const spend = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: corridor, receiver, amount: 1000n, suggestedParams: sp,
      });
      const rekey = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: corridor, receiver: corridor, amount: 0n, rekeyTo: testAddress(40), suggestedParams: sp,
      });
      const plannedGroup = algosdk.assignGroupID([spend, rekey]);
      const signedHex = (t: algosdk.Transaction) =>
        bytesToHex(algosdk.encodeMsgpack(new algosdk.SignedTransaction({
          txn: t,
          lsig: new algosdk.LogicSigAccount(new Uint8Array([0x06, 0x81, 0x01])).lsig,
        })));

      let componentTargets: number[] = [];
      let cosignerTargets: number[] = [];
      let assembleTargets: number[] = [];
      let cosignedAssembly: number[] = [];

      (user as any).planRequests = async () => ({
        transactions: plannedGroup.map((item) => encodeTransaction(item)),
      });
      (user as any).requestComponents = async (request: any) => {
        componentTargets = request.targets.map((t: any) => t.target_index);
        return {
          request_id: "base-id",
          components: request.targets.map((t: any) => ({
            target_index: t.target_index, kind: "base", auth_address: corridor,
            base_signatures: ["base-sig"], lsig_resources: { program_bytes: 1500, argument_bytes: 1232, max_opcode_cost: 20000 },
            assembly_receipt: "receipt", signature_scheme: "aplane.falcon1024.v1",
            path: t.target_index === 0 ? "spend" : "listed_rekey",
          })),
        };
      };
      (cosigner as any).requestComponents = async (request: any) => {
        cosignerTargets = request.targets.map((t: any) => t.target_index);
        return {
          request_id: "cosigner-id",
          components: request.targets.map((t: any) => ({
            target_index: t.target_index, kind: "cosigner", signature: "cosigner-sig",
            signature_scheme: KEY_TYPE_WITNESS_FALCON1024,
          })),
        };
      };
      (user as any).signRequests = async () => {
        throw new Error("a cosigned sender's transaction went to /sign");
      };
      (user as any).requestAssemble = async (request: any) => {
        assembleTargets = request.targets.map((t: any) => t.target_index);
        cosignedAssembly = request.targets.filter((t: any) => t.cosigner_signature).map((t: any) => t.target_index);
        return { request_id: "assembly-id", signed_group: plannedGroup.map(signedHex) };
      };

      const result = await signCosignedWithHeldKeys({
        userClient: user,
        cosignerClient: cosigner,
        cosignerComponentKey: "COSIGNER_COMPONENT",
        preparedGroup: {
          transactions: [
            held({ transaction: spend, authAddress: corridor }, {
              address: corridor, publicKeyHex: "", keyType: "aplane.falcon1024.v1",
              signingFlow: SIGNING_FLOW_COSIGNED2, cosignerComponentKeyType: KEY_TYPE_WITNESS_FALCON1024,
              isGenericLsig: false,
              logicSigResources: {
                spend: { programBytes: 5308, argumentBytes: 3358, maxOpcodeCost: 20000 },
                listedRekey: { programBytes: 5308, argumentBytes: 1583, maxOpcodeCost: 20000 },
              },
              host: {
                contract: "bounded2", baseSignatureArgLayout: { count: 1, maxSizes: [1280] },
                rekey: "refused", rekeyList: { contract: "rekey_list1", depth: 4 },
                runtimeArgs: [], derivedArgs: [], argumentLayout: [],
                bounds: { spendEffects: ["pay"], maxFee: 1000, layer3Policy: "merkle_allowlist" },
                cosigner: {
                  contract: "cosigner2", componentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                  publicKeyHex: "aabb", requiredOn: ["spend"],
                },
              },
            }),
            { transaction: rekey, authAddress: corridor },
          ],
        },
      } as any);
      assert.equal(result.signedGroup.length, 2);
      assert.deepEqual(componentTargets, [0, 1]);
      assert.deepEqual(cosignerTargets, [0]);
      assert.deepEqual(assembleTargets, [0, 1]);
      assert.deepEqual(cosignedAssembly, [0]);
    });

    it("needs no cosigner configured when no cosigned target takes one", async () => {
      // A rekeys-only cosigned account with a rekey-to list sends a spend and a
      // listed rekey: both are targets, and neither takes a cosigner.
      const account = testAddress(41);
      const receiver = testAddress(42);
      const user = new SignerClient("http://localhost:11270");
      const sp = {
        fee: 1000n, minFee: 1000n, firstValid: 1n, lastValid: 100n,
        genesisHash: new Uint8Array(32), genesisID: "testnet-v1", flatFee: true,
      };
      const spend = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: account, receiver, amount: 1000n, suggestedParams: sp,
      });
      const rekey = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: account, receiver: account, amount: 0n, rekeyTo: testAddress(43), suggestedParams: sp,
      });
      const plannedGroup = algosdk.assignGroupID([spend, rekey]);
      const signedHex = (t: algosdk.Transaction) =>
        bytesToHex(algosdk.encodeMsgpack(new algosdk.SignedTransaction({
          txn: t,
          lsig: new algosdk.LogicSigAccount(new Uint8Array([0x06, 0x81, 0x01])).lsig,
        })));
      let componentTargets: number[] = [];
      let cosignedAssembly: number[] = [];
      (user as any).planRequests = async () => ({
        transactions: plannedGroup.map((item) => encodeTransaction(item)),
      });
      (user as any).requestComponents = async (request: any) => {
        componentTargets = request.targets.map((t: any) => t.target_index);
        return {
          request_id: "base-id",
          components: request.targets.map((t: any) => ({
            target_index: t.target_index, kind: "base", auth_address: account,
            base_signatures: ["base-sig"], lsig_resources: { program_bytes: 1500, argument_bytes: 1232, max_opcode_cost: 20000 },
            assembly_receipt: "receipt", signature_scheme: "aplane.falcon1024.v1",
            path: t.target_index === 0 ? "spend" : "listed_rekey",
          })),
        };
      };
      (user as any).requestAssemble = async (request: any) => {
        cosignedAssembly = request.targets.filter((t: any) => t.cosigner_signature).map((t: any) => t.target_index);
        return { request_id: "assembly-id", signed_group: plannedGroup.map(signedHex) };
      };

      const result = await signCosignedWithHeldKeys({
        userClient: user,
        preparedGroup: {
          transactions: [
            held({ transaction: spend, authAddress: account }, {
              address: account, publicKeyHex: "", keyType: "aplane.falcon1024.v1",
              signingFlow: SIGNING_FLOW_COSIGNED2, cosignerComponentKeyType: KEY_TYPE_WITNESS_FALCON1024,
              isGenericLsig: false,
              logicSigResources: {
                spend: { programBytes: 5308, argumentBytes: 1423, maxOpcodeCost: 20000 },
                spendingRekey: { programBytes: 5308, argumentBytes: 2846, maxOpcodeCost: 20000 },
                listedRekey: { programBytes: 5308, argumentBytes: 1583, maxOpcodeCost: 20000 },
              },
              host: {
                contract: "bounded2", baseSignatureArgLayout: { count: 1, maxSizes: [1280] },
                rekey: "spending_key", rekeyList: { contract: "rekey_list1", depth: 4 },
                runtimeArgs: [], derivedArgs: [], argumentLayout: [],
                bounds: { spendEffects: ["pay"], maxFee: 1000, layer3Policy: "merkle_allowlist" },
                cosigner: {
                  contract: "cosigner2", componentKeyType: KEY_TYPE_WITNESS_FALCON1024,
                  publicKeyHex: "aabb", requiredOn: ["spending_rekey"],
                },
              },
            }),
            { transaction: rekey, authAddress: account },
          ],
        },
      } as any);
      assert.equal(result.signedGroup.length, 2);
      assert.equal(result.cosignerComponentResponses.length, 0);
      assert.deepEqual(componentTargets, [0, 1]);
      assert.deepEqual(cosignedAssembly, []);
    });

    it("refuses a group with no position that needs the cosigned flow", async () => {
      const corridor = testAddress(34);
      const rekeyOnly = testAddress(35);
      const receiver = testAddress(36);
      const suggestedParams = {
        fee: 1000n, minFee: 1000n, firstValid: 1n, lastValid: 100n,
        genesisHash: new Uint8Array(32), genesisID: "testnet-v1.0", flatFee: true,
      };
      const corridorRekey = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: corridor, receiver: corridor, amount: 0n, rekeyTo: testAddress(37), suggestedParams,
      });
      const rekeyOnlySpend = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: rekeyOnly, receiver, amount: 1000n, suggestedParams,
      });
      const items = [
        held({ transaction: corridorRekey, authAddress: corridor }, {
          address: corridor, publicKeyHex: "", keyType: "aplane.falcon1024.v1",
          signingFlow: SIGNING_FLOW_COSIGNED2, isGenericLsig: false,
          host: {
            contract: "bounded2", baseSignatureArgLayout: { count: 1, maxSizes: [1280] },
            rekey: "refused", rekeyList: { contract: "rekey_list1", depth: 4 },
            runtimeArgs: [], derivedArgs: [], argumentLayout: [],
            bounds: { spendEffects: ["pay"], maxFee: 1000, layer3Policy: "merkle_allowlist" },
            cosigner: {
              contract: "cosigner2", componentKeyType: KEY_TYPE_WITNESS_FALCON1024,
              publicKeyHex: "aabb", requiredOn: ["spend"],
            },
          },
        }),
        held({ transaction: rekeyOnlySpend, authAddress: rekeyOnly }, {
          address: rekeyOnly, publicKeyHex: "", keyType: "aplane.falcon1024.v1",
          signingFlow: SIGNING_FLOW_COSIGNED2, isGenericLsig: false,
          host: {
            contract: "bounded2", baseSignatureArgLayout: { count: 1, maxSizes: [1280] },
            rekey: "spending_key", runtimeArgs: [], derivedArgs: [], argumentLayout: [],
            bounds: { spendEffects: ["pay"], maxFee: 1000, layer3Policy: "fixed_allowlist" },
            cosigner: {
              contract: "cosigner2", componentKeyType: KEY_TYPE_WITNESS_FALCON1024,
              publicKeyHex: "aabb", requiredOn: ["spending_rekey"],
            },
          },
        }),
      ];
      for (const item of items) {
        const user = new SignerClient("http://localhost:11270");
        (user as any).planRequests = async () => { throw new Error("unexpected /plan"); };
        (user as any).signRequests = async () => { throw new Error("unexpected /sign"); };
        await assert.rejects(
          signCosignedWithHeldKeys({
            userClient: user,
            preparedGroup: { transactions: [item] },
          } as any),
          /no position that needs the cosigned flow; use sendPrepared or \/sign/,
        );
      }
    });
  });

  describe("planGroup", () => {
    const createMockTxn = () => fakePayment();

    it("returns plan with transactions and mutations", async () => {
      mockFetch.mockImplementationOnce(signerFetch({ feeRaise: { 0: 2000 }, dummies: 1 }));

      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.planGroup>[0][0];
      const result = await client.planGroup([mockTxn]);

      assert.equal(result.transactions.length, 2);
      assert.equal(result.mutations?.dummiesAdded, 1);
      assert.equal(result.mutations?.totalFeesDelta, 2000);
    });

    it("rejects a plan that changes the transaction", async () => {
      const other = fakePayment(41, 45, 100_000_000);
      mockFetch.mockImplementationOnce(signerFetch({
        tamper: (body) => {
          body.transactions = [encodeTransaction(other)];
        },
      }));

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.planGroup([createMockTxn()]),
        /verify signer plan: signer changed unreported fields at original position 1/,
      );
    });

    it("rejects a plan that disagrees with its mutation report", async () => {
      const cases: Array<[(body: any) => void, RegExp]> = [
        [(body) => { body.mutations.dummies_added = 0; }, /dummies_added 0 does not match appended count 1/],
        [(body) => { body.mutations.total_fees_delta = 1; }, /total_fees_delta 1 does not match observed delta 2000/],
        [(body) => { body.mutations.fees_modified = []; }, /unreported fields at original position 1/],
        [(body) => { body.transactions[0] = body.transactions[0].slice(4); }, /planned transaction 1: missing TX prefix/],
        [(body) => { body.transactions[0] += "00"; }, /planned transaction 1: /],
        [(body) => { body.transactions = []; }, /want at least 1/],
        [(body) => { delete body.mutations; }, /appended 1 transaction\(s\) without a mutation report/],
      ];
      const client = new SignerClient("http://localhost:11270");
      for (const [tamper, error] of cases) {
        mockFetch.mockImplementationOnce(signerFetch({ feeRaise: { 0: 2000 }, dummies: 1, tamper }));
        await assert.rejects(client.planGroup([createMockTxn()]), error);
      }
    });

    it("throws AuthenticationError on 401", async () => {
      mockFetch.mockResolvedValueOnce({ status: 401, ok: false });
      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.planGroup>[0][0];
      await assert.rejects(client.planGroup([mockTxn]), AuthenticationError);
    });

    it("throws on server error in response", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({ error: "Internal error" }),
      });
      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.planGroup>[0][0];
      await assert.rejects(client.planGroup([mockTxn]), SignerError);
    });

    // Object keys are strings at runtime. A key that Number() maps onto a
    // plausible index but that no numeric lookup matches, or one that yields
    // NaN and so passes every relational range check, would otherwise be
    // dropped silently and the request would go out with no declaration.
    it("rejects non-canonical index keys instead of dropping the entry", async () => {
      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.planGroup>[0][0];
      const resources = { programBytes: 1612, argumentBytes: 1423, maxOpcodeCost: 20000 };

      for (const key of ["01", "1.0", " 1", "abc", "1e0", ""]) {
        await assert.rejects(
          client.planGroup([mockTxn, mockTxn], [null, null], undefined, undefined, {
            [key]: resources,
          } as any),
          /lsigResources index .* is not a canonical transaction index/,
          `lsigResources key ${JSON.stringify(key)} should be rejected`,
        );
        await assert.rejects(
          client.planGroup([mockTxn, mockTxn], [null, null], undefined, {
            [key]: "AAAA",
          } as any),
          /passthrough index .* is not a canonical transaction index/,
          `passthrough key ${JSON.stringify(key)} should be rejected`,
        );
      }

      await assert.rejects(
        client.planGroup([mockTxn], [null], undefined, undefined, { 5: resources }),
        /lsigResources index 5 out of range for 1 transactions/,
      );
      await assert.rejects(
        client.planGroup([mockTxn], [null], undefined, undefined, { "-1": resources } as any),
        /lsigResources index -1 out of range for 1 transactions/,
      );
    });

    it("applies a canonical index key to the matching slot", async () => {
      mockFetch.mockImplementationOnce(signerFetch());
      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.planGroup>[0][0];

      await client.planGroup([mockTxn, fakePayment(43, 44)], [fakeAddress(50), null], undefined, undefined, {
        1: { programBytes: 1612, argumentBytes: 1423, maxOpcodeCost: 20000 },
      });

      const body = JSON.parse(mockFetch.mock.calls[0][1].body);
      assert.equal(body.requests[0].lsig_resources, undefined);
      assert.equal(body.requests[1].lsig_resources.program_bytes, 1612);
    });
  });

  describe("signTransactions with passthrough", () => {
    const createMockTxn = () => fakePayment();

    it("carries LogicSig resources on passthrough entries", () => {
      const client = new SignerClient("http://localhost:11270");
      const presigned = signedHex(fakePayment());
      const body = (client as any).buildSignRequestBody(
        [null],
        [null],
        undefined,
        { 0: hexToBytes(presigned) },
        { 0: { programBytes: 1612, argumentBytes: 1423, maxOpcodeCost: 20000 } },
        false,
      );
      assert.deepEqual(body.requests, [{
        signed_txn_hex: presigned,
        lsig_resources: {
          program_bytes: 1612,
          argument_bytes: 1423,
          max_opcode_cost: 20000,
        },
      }]);
    });

    it("rejects indexed LogicSig resources on sign-mode entries", () => {
      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.signTransactions>[0][0];
      assert.throws(
        () => (client as any).buildSignRequestBody(
          [mockTxn],
          ["AUTH"],
          undefined,
          undefined,
          { 0: { programBytes: 1612, argumentBytes: 1423, maxOpcodeCost: 20000 } },
          false,
        ),
        /allowed only for foreign or passthrough/,
      );
    });

    it("rejects foreign entries before calling /sign", async () => {
      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.signTransactions>[0][0];

      await assert.rejects(
        client.signTransactions([mockTxn, mockTxn], [fakeAddress(51), null]),
        { message: /foreign entries are only supported on \/plan/ },
      );
      assert.equal(mockFetch.mock.calls.length, 0);
    });

    it("refuses a passthrough entry that is not bytes before calling /sign", async () => {
      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.signTransactions>[0][0];
      const presigned = signedHex(fakePayment());
      for (const entry of [presigned, Buffer.from(presigned, "hex").toString("base64")]) {
        await assert.rejects(
          client.signTransactions([mockTxn, null], [fakeAddress(51), null], undefined, { 1: entry as any }),
          { message: "passthrough[1] must be signed transaction bytes (a Uint8Array), not a string" },
        );
        await assert.rejects(
          client.planGroup([mockTxn, null], [fakeAddress(51), null], undefined, { 1: entry as any }),
          { message: "passthrough[1] must be signed transaction bytes (a Uint8Array), not a string" },
        );
      }
      await assert.rejects(
        client.signTransactions([null], [null], undefined, { 0: new Uint8Array(0) }),
        { message: /invalid passthrough\[0\]: empty signed transaction/ },
      );
      assert.equal(mockFetch.mock.calls.length, 0);
    });
  });

  describe("signing errors", () => {
    const createMockTxn = () => fakePayment();

    it("rejects truncated /sign responses", async () => {
      queueStatusResponse();
      mockFetch.mockImplementationOnce(signerFetch({
        tamper: (body) => {
          body.signed = body.signed.slice(0, 1);
        },
      }));

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.signRequests(signEntries(fakePayment(41, 42), fakePayment(43, 44))),
        /want at least 2/
      );
    });

    it("rejects empty signed slot for sign-mode request", async () => {
      queueStatusResponse();
      mockFetch.mockImplementationOnce(signerFetch({
        tamper: (body) => {
          body.signed[1] = "";
        },
      }));

      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.signRequests(signEntries(fakePayment(41, 42), fakePayment(43, 44))),
        /no signature for position 2/
      );
    });

    it("leaves a foreign slot empty", async () => {
      queueStatusResponse();
      mockFetch.mockImplementationOnce(signerFetch());

      const grouped = algosdk.assignGroupID([fakePayment(41, 42), fakePayment(43, 44)]);
      const entries = signEntries(...grouped);
      entries[1] = { txn_bytes_hex: entries[1].txn_bytes_hex };
      const client = new SignerClient("http://localhost:11270");
      const data = await client.signRequests(entries);
      assert.deepEqual(data.signed, [signedHex(grouped[0]), ""]);
      assert.equal(data.mutations?.foreignCount, 1);
    });

    it("throws AuthenticationError on 401", async () => {
      queueStatusResponse();
      mockFetch.mockResolvedValueOnce({
        status: 401,
        ok: false,
      });

      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.signTransaction>[0];

      await assert.rejects(client.signTransaction(mockTxn), AuthenticationError);
    });

    it("throws locked error when sign 403 carries locked code", async () => {
      queueStatusResponse();
      mockFetch.mockResolvedValueOnce({
        status: 403,
        ok: false,
        json: async () => ({ error: "signer is locked", code: "locked" }),
      });

      const client = new SignerClient("http://localhost:11270");
      const lockedTxn = createMockTxn() as Parameters<typeof client.signTransaction>[0];
      await assert.rejects(
        client.signTransaction(lockedTxn, fakeAddress(52)),
        SignerUnavailableError
      );
    });

    it("treats sign 403 without a code as a generic error, not rejected", async () => {
      queueStatusResponse();
      mockFetch.mockResolvedValueOnce({
        status: 403,
        ok: false,
        json: async () => ({ error: "Operator rejected" }),
      });

      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.signTransaction>[0];

      await assert.rejects(client.signTransaction(mockTxn), (error: unknown) => {
        assert.ok(error instanceof SignerError);
        assert.ok(!(error instanceof SigningRejectedError));
        assert.ok(!(error instanceof SignerUnavailableError));
        assert.equal(error.code, "");
        return true;
      });
    });

    it("throws SigningRejectedError on 403", async () => {
      queueStatusResponse();
      mockFetch.mockResolvedValueOnce({
        status: 403,
        ok: false,
        json: async () => ({ error: "Operator rejected", code: "forbidden" }),
      });

      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.signTransaction>[0];

      await assert.rejects(client.signTransaction(mockTxn), SigningRejectedError);
    });

    it("keeps rekey_target_not_valid on a plain SignerError, not a rejection", async () => {
      const message = "transaction 0: rekey_target_not_valid: cannot rekey to ADDR: this signer holds its aplane key (aplane.htlc.v1), which is not a valid rekey target (valid_rekey_target: false)";
      queueStatusResponse();
      mockFetch.mockResolvedValueOnce({
        status: 403,
        ok: false,
        json: async () => ({ error: message, code: ErrorCodes.RekeyTargetNotValid }),
      });

      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.signTransaction>[0];

      assert.equal(ErrorCodes.RekeyTargetNotValid, "rekey_target_not_valid");
      await assert.rejects(client.signTransaction(mockTxn), (error: unknown) => {
        assert.ok(error instanceof SignerError);
        assert.ok(!(error instanceof SigningRejectedError));
        assert.ok(!(error instanceof SignerUnavailableError));
        assert.equal(error.code, ErrorCodes.RekeyTargetNotValid);
        assert.equal(error.message, message);
        return true;
      });
    });

    it("throws SignerUnavailableError on 503", async () => {
      queueStatusResponse();
      mockFetch.mockResolvedValueOnce({
        status: 503,
        ok: false,
        json: async () => ({ error: "Signer locked" }),
      });

      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.signTransaction>[0];

      await assert.rejects(client.signTransaction(mockTxn), SignerUnavailableError);
    });

    it("does not map an uncoded 'not found' message to KeyNotFoundError", async () => {
      queueStatusResponse();
      mockFetch.mockResolvedValueOnce({
        status: 400,
        ok: false,
        json: async () => ({ error: "Key not found: INVALID_ADDRESS" }),
        text: async () => "Key not found: INVALID_ADDRESS",
      });

      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.signTransaction>[0];

      await assert.rejects(client.signTransaction(mockTxn), (error: unknown) => {
        assert.ok(error instanceof SignerError);
        assert.ok(!(error instanceof KeyNotFoundError));
        assert.equal(error.code, "");
        return true;
      });
    });

    it("throws KeyNotFoundError on 400 with not_found code regardless of wording", async () => {
      queueStatusResponse();
      mockFetch.mockResolvedValueOnce({
        status: 400,
        ok: false,
        json: async () => ({ error: "auth address unavailable", code: "not_found" }),
        text: async () => "auth address unavailable",
      });

      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.signTransaction>[0];

      await assert.rejects(client.signTransaction(mockTxn), KeyNotFoundError);
    });

    it("does not map 400 with a non-not_found code to KeyNotFoundError", async () => {
      queueStatusResponse();
      mockFetch.mockResolvedValueOnce({
        status: 400,
        ok: false,
        json: async () => ({ error: "group not found in request", code: "bad_request" }),
        text: async () => "group not found in request",
      });

      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.signTransaction>[0];

      await assert.rejects(
        client.signTransaction(mockTxn),
        (err: unknown) => err instanceof SignerError && !(err instanceof KeyNotFoundError)
      );
    });

    it("throws SignerUnavailableError on timeout", async () => {
      const abortError = new Error("Abort");
      abortError.name = "AbortError";
      queueStatusResponse();
      mockFetch.mockRejectedValueOnce(abortError);
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({ state: "canceled" }),
      });

      const client = new SignerClient("http://localhost:11270", 100);
      const mockTxn = createMockTxn() as Parameters<typeof client.signTransaction>[0];

      await assert.rejects(client.signTransaction(mockTxn), SignerUnavailableError);
      assert.equal(mockFetch.mock.calls.length, 3);
      assert.equal(mockFetch.mock.calls[1][0], "http://localhost:11270/sign");
      const signBody = JSON.parse(mockFetch.mock.calls[1][1].body);
      assert.match(signBody.request_id, /^sdk-[0-9a-f]{32}$/);
      assert.equal(mockFetch.mock.calls[2][0], "http://localhost:11270/sign/cancel");
      const cancelBody = JSON.parse(mockFetch.mock.calls[2][1].body);
      assert.equal(cancelBody.request_id, signBody.request_id);
    });

    it("uses caller-supplied requestId for signing and cancel", async () => {
      const abortError = new Error("Abort");
      abortError.name = "AbortError";
      queueStatusResponse();
      mockFetch.mockRejectedValueOnce(abortError);
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({ state: "canceled" }),
      });

      const client = new SignerClient("http://localhost:11270", 100);
      const mockTxn = createMockTxn() as Parameters<typeof client.signTransaction>[0];

      await assert.rejects(
        client.signTransaction(mockTxn, undefined, undefined, { requestId: "app-owned-id" }),
        SignerUnavailableError,
      );

      const signBody = JSON.parse(mockFetch.mock.calls[1][1].body);
      const cancelBody = JSON.parse(mockFetch.mock.calls[2][1].body);
      assert.equal(signBody.request_id, "app-owned-id");
      assert.equal(cancelBody.request_id, "app-owned-id");
    });

    it("sends best-effort cancel when caller AbortSignal aborts signing", async () => {
      const previousFetch = globalThis.fetch;
      const calls: any[][] = [];
      const controller = new AbortController();
      const abortError = new Error("Abort");
      abortError.name = "AbortError";

      globalThis.fetch = (async (url: string, options: any) => {
        calls.push([url, options]);
        if (url.endsWith("/status")) {
          return {
            status: 200,
            ok: true,
            json: async () => ({
              state: "unlocked",
              signer_locked: false,
              key_count: 37,
              keyset_revision: 4,
              approval_wait_seconds: 60,
            }),
          } as Response;
        }
        if (url.endsWith("/sign")) {
          if (options.signal.aborted) {
            throw abortError;
          }
          await new Promise((_resolve, reject) => {
            options.signal.addEventListener("abort", () => reject(abortError), { once: true });
            controller.abort();
          });
        }
        return {
          status: 200,
          ok: true,
          json: async () => ({ state: "canceled" }),
        } as Response;
      }) as typeof fetch;

      try {
        const client = new SignerClient("http://localhost:11270");
        const mockTxn = createMockTxn() as Parameters<typeof client.signTransaction>[0];

        await assert.rejects(
          client.signTransaction(mockTxn, undefined, undefined, {
            requestId: "abort-owned-id",
            signal: controller.signal,
          }),
          SignerUnavailableError,
        );
      } finally {
        globalThis.fetch = previousFetch;
      }

      assert.equal(calls[1][0], "http://localhost:11270/sign");
      assert.equal(calls[2][0], "http://localhost:11270/sign/cancel");
      assert.equal(JSON.parse(calls[2][1].body).request_id, "abort-owned-id");
    });

    it("continues signing with fallback timeout when status discovery fails", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 503,
        ok: false,
        json: async () => ({ error: "locked" }),
      });
      mockFetch.mockImplementationOnce(signerFetch());

      const client = new SignerClient("http://localhost:11270");
      const mockTxn = createMockTxn() as Parameters<typeof client.signTransaction>[0];

      const signed = await client.signTransaction(mockTxn);

      assert.deepEqual(signed.map(bytesToHex), [signedHex(mockTxn)]);
      assert.equal(mockFetch.mock.calls[0][0], "http://localhost:11270/status");
      assert.equal(mockFetch.mock.calls[1][0], "http://localhost:11270/sign");
    });

    it("uses discovered approval wait plus slack for signing timeout", async () => {
      queueStatusResponse(120);

      const client = new SignerClient("http://localhost:11270");
      await client.getStatus();

      assert.equal((client as any).signRequestTimeout(), 150000);
    });

    it("falls back for invalid discovered approval wait", async () => {
      queueStatusResponse(31 * 60);

      const client = new SignerClient("http://localhost:11270");
      await client.getStatus();

      assert.equal((client as any).signRequestTimeout(), 360000);
    });
  });

  describe("signRequests", () => {
    // Audit finding 24: the wire report is snake_case, and callers read the
    // typed camelCase fields.
    it("returns the mutation report in its typed camelCase form", async () => {
      queueStatusResponse();
      mockFetch.mockImplementationOnce(signerFetch({ feeRaise: { 0: 2000 }, dummies: 1 }));

      const client = new SignerClient("http://localhost:11270");
      const result = await client.signRequests(signEntries(fakePayment()));

      assert.equal(result.mutations?.dummiesAdded, 1);
      assert.equal(result.mutations?.groupIdChanged, true);
      assert.deepEqual(result.mutations?.feesModified, [0]);
      assert.equal(result.mutations?.totalFeesDelta, 2000);
      assert.equal(result.mutations?.originalCount, 1);
      assert.equal(result.mutations?.finalCount, 2);
    });

    it("sends raw signing requests and returns raw response", async () => {
      queueStatusResponse();
      mockFetch.mockImplementationOnce(signerFetch());

      const txn = fakePayment();
      const entry = {
        txn_bytes_hex: encodeTransaction(txn),
        auth_address: txn.sender.toString(),
      };
      const client = new SignerClient("http://localhost:11270");
      const result = await client.signRequests([{ ...entry }], { requestId: "raw-requests-id" });

      assert.deepEqual(result, { signed: [signedHex(txn)] });
      assert.equal(mockFetch.mock.calls[1][0], "http://localhost:11270/sign");
      assert.deepEqual(JSON.parse(mockFetch.mock.calls[1][1].body), {
        request_id: "raw-requests-id",
        requests: [entry],
      });
    });

    it("rejects non-canonical transaction bytes before fetch", async () => {
      const client = new SignerClient("http://localhost:11270");
      const canonical = encodeTransaction(fakePayment());
      const callsBefore = mockFetch.mock.calls.length;
      await assert.rejects(
        client.signRequests([{ txn_bytes_hex: canonical.slice(4), auth_address: "AUTH" }]),
        /transaction 1: txn_bytes_hex: missing TX prefix/,
      );
      await assert.rejects(
        client.signRequests([{ txn_bytes_hex: `${canonical}00`, auth_address: "AUTH" }]),
        /transaction 1: txn_bytes_hex: /,
      );
      assert.equal(mockFetch.mock.calls.length, callsBefore);
    });

    it("validates raw group request IDs", async () => {
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.signRequests([{ txn_bytes_hex: "545801" }], { requestId: "bad id" }),
        { message: /invalid character/ },
      );
    });

    it("rejects unsupported raw native-PQ schemes before fetch", async () => {
      const client = new SignerClient("http://localhost:11270");
      const callsBefore = mockFetch.mock.calls.length;
      await assert.rejects(
        client.signRequests([{ txn_bytes_hex: "545801", pq_scheme: "f2" }]),
        /unsupported pq_scheme/,
      );
      assert.equal(mockFetch.mock.calls.length, callsBefore);
    });

    const invalidRawRequestCases: Array<{
      name: string;
      requests: any[];
      error: RegExp;
    }> = [
      {
        name: "LogicSig resources on a sign-mode slot",
        requests: [{
          txn_bytes_hex: "545801",
          auth_address: "AUTH",
          lsig_resources: { program_bytes: 1, argument_bytes: 0, max_opcode_cost: 1 },
        }],
        error: /lsig_resources is allowed only for foreign or passthrough/,
      },
      {
        name: "invalid passthrough LogicSig resources",
        requests: [{
          signed_txn_hex: "aabb",
          lsig_resources: { program_bytes: 0, argument_bytes: 0, max_opcode_cost: 0 },
        }],
        error: /LogicSig resources are invalid/,
      },
      {
        name: "mixed passthrough and foreign slots",
        requests: [
          { txn_bytes_hex: "545801", pq_scheme: "f1" },
          { signed_txn_hex: "aabb" },
        ],
        error: /cannot mix passthrough and foreign transactions/,
      },
      {
        name: "an all-foreign group",
        requests: [{ txn_bytes_hex: "545801", pq_scheme: "f1" }],
        error: /no signable transactions/,
      },
    ];
    for (const testCase of invalidRawRequestCases) {
      it(`rejects raw ${testCase.name} before fetch`, async () => {
        const client = new SignerClient("http://localhost:11270");
        const callsBefore = mockFetch.mock.calls.length;
        await assert.rejects(client.signRequests(testCase.requests), testCase.error);
        assert.equal(mockFetch.mock.calls.length, callsBefore);
      });
    }
  });

  describe("client-side signed simulation", () => {
    it("uses ordinary signing before calling the caller's algod", async () => {
      const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: fakeAccount(1),
        receiver: testAddress(2),
        amount: 1n,
        suggestedParams: {
          fee: 1000n,
          minFee: 1000n,
          firstValid: 1n,
          lastValid: 100n,
          genesisHash: new Uint8Array(32),
          genesisID: "testnet-v1",
          flatFee: true,
        },
      });
      const signedBytes = algosdk.encodeMsgpack(authorize(txn, txn.sender.toString()));
      const signedHex = bytesToHex(signedBytes);

      queueStatusResponse();
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          signed: [signedHex],
          mutations: { original_count: 1, final_count: 1 },
        }),
      });

      const simulationRequests: algosdk.modelsv2.SimulateRequest[] = [];
      const algodClient = {
        simulateTransactions: (request: algosdk.modelsv2.SimulateRequest) => {
          simulationRequests.push(request);
          return {
            do: async () => ({
              lastRound: 7n,
              version: 2n,
              txnGroups: [{ failureMessage: "logic eval error", txnResults: [] }],
            }),
          };
        },
      } as any;

      const client = new SignerClient("http://localhost:11270");
      const result = await client.simulatePreparedGroup(algodClient, {
        transactions: [{ transaction: txn, authAddress: txn.sender.toString() }],
      });

      assert.equal(mockFetch.mock.calls[1][0], "http://localhost:11270/sign");
      assert.equal(mockFetch.mock.calls.some((call) => call[0].endsWith("/simulate")), false);
      assert.equal(simulationRequests.length, 1);
      assert.equal(simulationRequests[0].allowEmptySignatures, false);
      assert.equal(simulationRequests[0].fixSigners, false);
      assert.deepEqual(
        algosdk.encodeMsgpack(simulationRequests[0].txnGroups[0].txns[0]),
        signedBytes,
      );
      assert.deepEqual(result.signedGroup, [hexToBytes(signedHex)]);
      assert.deepEqual(result.txIds, [txn.txID()]);
      assert.equal(result.mutations?.finalCount, 1);
      assert.equal(result.failed, true);
    });

    // A native post-quantum signature travels in pqsig. An algosdk without that
    // field drops it on decode, so simulation would see an unsigned transaction.
    it("keeps a native post-quantum signature through simulation", async () => {
      const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: fakePQAccount(7),
        receiver: testAddress(2),
        amount: 1n,
        suggestedParams: {
          fee: 1000n,
          minFee: 1000n,
          firstValid: 1n,
          lastValid: 100n,
          genesisHash: new Uint8Array(32),
          genesisID: "testnet-v1",
          flatFee: true,
        },
      });
      const signed = authorize(txn, txn.sender.toString());
      assert.notEqual(signed.pqsig, undefined);
      const signedBytes = algosdk.encodeMsgpack(signed);
      const signedHex = bytesToHex(signedBytes);

      queueStatusResponse();
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({
          signed: [signedHex],
          mutations: { original_count: 1, final_count: 1 },
        }),
      });

      const simulationRequests: algosdk.modelsv2.SimulateRequest[] = [];
      const algodClient = {
        simulateTransactions: (request: algosdk.modelsv2.SimulateRequest) => {
          simulationRequests.push(request);
          return {
            do: async () => ({ lastRound: 7n, version: 2n, txnGroups: [{ txnResults: [{ txnResult: {} }] }] }),
          };
        },
      } as any;

      const client = new SignerClient("http://localhost:11270");
      const result = await client.simulatePreparedGroup(algodClient, {
        transactions: [{ transaction: txn, authAddress: txn.sender.toString() }],
      });

      const simulated = simulationRequests[0].txnGroups[0].txns[0];
      assert.deepEqual(simulated.pqsig?.sig, signed.pqsig?.sig);
      assert.deepEqual(simulated.pqsig?.pk, signed.pqsig?.pk);
      assert.deepEqual(algosdk.encodeMsgpack(simulated), signedBytes);
      assert.deepEqual(result.signedGroup, [hexToBytes(signedHex)]);
    });

    // An answer without exactly one group result, an object holding one
    // transaction result per transaction, checked less than the group.
    const one = { txnResults: [{ txnResult: {} }] };
    const groupCounts: Array<{ name: string; answer: Record<string, unknown>; failure: string }> = [
      { name: "no group results", answer: { txnGroups: [] }, failure: "the node returned no result for the group" },
      { name: "no group result list", answer: {}, failure: "the node returned no result for the group" },
      {
        name: "two group results",
        answer: { txnGroups: [one, one] },
        failure: "the node returned 2 results for one group",
      },
      { name: "a null group result", answer: { txnGroups: [null] }, failure: "the node's result for the group is not an object" },
      { name: "a group result that is a list", answer: { txnGroups: [[]] }, failure: "the node's result for the group is not an object" },
      {
        name: "an empty group result",
        answer: { txnGroups: [{}] },
        failure: "the node returned 0 transaction results for 1 transactions",
      },
      {
        name: "a group result with no transaction results",
        answer: { txnGroups: [{ txnResults: [] }] },
        failure: "the node returned 0 transaction results for 1 transactions",
      },
      {
        name: "a group result with two transaction results",
        answer: { txnGroups: [{ txnResults: [{}, {}] }] },
        failure: "the node returned 2 transaction results for 1 transactions",
      },
      {
        name: "failed-at with no message",
        answer: { txnGroups: [{ ...one, failedAt: [0] }] },
        failure: "the node reported a failure without a message",
      },
      {
        name: "a failure message before a wrong count",
        answer: { txnGroups: [{ failureMessage: "logic eval error", failedAt: [0], txnResults: [] }] },
        failure: "logic eval error",
      },
      { name: "an empty failure message and failed-at", answer: { txnGroups: [{ ...one, failureMessage: "", failedAt: [] }] }, failure: "" },
      { name: "one passing group result", answer: { txnGroups: [one] }, failure: "" },
    ];
    for (const testCase of groupCounts) {
      it(`reports ${testCase.name} as ${testCase.failure ? "failed" : "passed"}`, async () => {
        const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
          sender: fakeAccount(1),
          receiver: testAddress(2),
          amount: 1n,
          suggestedParams: {
            fee: 1000n,
            minFee: 1000n,
            firstValid: 1n,
            lastValid: 100n,
            genesisHash: new Uint8Array(32),
            genesisID: "testnet-v1",
            flatFee: true,
          },
        });
        queueStatusResponse();
        mockFetch.mockResolvedValueOnce({
          status: 200,
          ok: true,
          json: async () => ({
            signed: [bytesToHex(algosdk.encodeMsgpack(authorize(txn, txn.sender.toString())))],
            mutations: { original_count: 1, final_count: 1 },
          }),
        });
        const algodClient = {
          simulateTransactions: () => ({ do: async () => ({ lastRound: 7n, version: 2n, ...testCase.answer }) }),
        } as any;

        const client = new SignerClient("http://localhost:11270");
        const result = await client.simulatePreparedGroup(algodClient, {
          transactions: [{ transaction: txn, authAddress: txn.sender.toString() }],
        });
        assert.equal(result.failed, testCase.failure !== "");
        assert.equal(result.failureMessage, testCase.failure);
      });
    }

    it("requires algod before contacting the signer", async () => {
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(
        client.simulatePreparedGroup(null as any, { transactions: [] }),
        /algodClient is required/,
      );
      assert.equal(mockFetch.mock.calls.length, 0);
    });

    it("requires algod before starting cosigned signing", async () => {
      await assert.rejects(
        simulatePreparedCosignedGroup(null as any, {} as any),
        /algodClient is required/,
      );
      assert.equal(mockFetch.mock.calls.length, 0);
    });
  });

  describe("cancelSignRequest", () => {
    it("returns cancel state", async () => {
      mockFetch.mockResolvedValueOnce({
        status: 200,
        ok: true,
        json: async () => ({ state: "not_found" }),
      });

      const client = new SignerClient("http://localhost:11270");
      const result = await client.cancelSignRequest("sdk-test");

      assert.equal(result.state, "not_found");
      assert.equal(mockFetch.mock.calls[0][0], "http://localhost:11270/sign/cancel");
      assert.deepEqual(JSON.parse(mockFetch.mock.calls[0][1].body), { request_id: "sdk-test" });
    });

    it("validates request id", async () => {
      const client = new SignerClient("http://localhost:11270");
      await assert.rejects(client.cancelSignRequest(""), { message: /request_id is required/ });
      await assert.rejects(client.cancelSignRequest("bad id"), { message: /invalid character/ });
    });
  });

  // Every 200 answer is read against its declared shape. An answer that
  // cannot be read, at a request that releases no signature, is a plain
  // SignerError: never a TypeError or SyntaxError, and never coerced.
  describe("answers of requests that release no signature", () => {
    /** A 200 whose body is raw, read as Response.json() reads it. */
    const answerRaw = (raw: string) => mockFetch.mockResolvedValueOnce({
      status: 200,
      ok: true,
      json: async () => JSON.parse(raw),
    });
    const client = () => new SignerClient("http://localhost:11270");
    const plain = (error: unknown) => {
      assert.ok(error instanceof SignerError, `want a SignerError, got ${String(error)}`);
      assert.match((error as Error).message, /^Server returned (invalid JSON|a malformed response: )/);
      return true;
    };
    const txn = fakePayment();
    const cases: Array<[string, () => Promise<unknown>, string[]]> = [
      ["/status", () => client().getStatus(), [
        "", "null", "[]", '"ok"', '{"signer_locked":"yes"}', '{"key_count":"3"}',
        '{"keyset_revision":-1}', '{"warnings":["a",7]}', '{"rotating":[{"account":5}]}',
      ]],
      ["/keys", () => client().listKeys(true), [
        "", "null", '{"keys":"x"}', '{"keys":[{"address":42}]}', '{"keys":[{"is_witness_key":"no"}]}',
        '{"keys":[{"host":{"bounds":{"max_fee":"1000"}}}]}',
        '{"keys":[{"valid_rekey_target":"true"}]}', '{"keys":[{"valid_rekey_target":1}]}',
      ]],
      ["/keytypes", () => client().listKeyTypes(), [
        "", "null", '{"key_types":"x"}', '{"key_types":[{"creation_params":[{"min":-1}]}]}',
        '{"key_types":[{"mnemonic_import":"yes"}]}',
        '{"key_types":[{"valid_rekey_target":"true"}]}', '{"key_types":[{"valid_rekey_target":1}]}',
        '{"key_types":[{"creation_params":[{"max":-1}]}]}', '{"key_types":[{"creation_params":[{"max":1.5}]}]}',
        '{"key_types":[{"creation_params":[{"min":0.5}]}]}', '{"key_types":[{"creation_params":[{"max":"5"}]}]}',
        '{"key_types":[{"creation_params":[{"max":1e400}]}]}', '{"key_types":[{"creation_params":[{"max":1e30}]}]}',
      ]],
      ["/admin/generate", () => client().generateKey("native.ed25519"), [
        "", "null", '{"address":5}', '{"is_witness_key":"true"}',
      ]],
      ["/admin/generate/prepare", () => client().prepareGenerateKey("native.ed25519"), [
        "", "null", "[]", '{"key_type":5}', '{"warnings":"x"}', '{"host":{"cosigner":{"component_key_id":7}}}',
      ]],
      ["/cosigners", () => client().listCosigners(), [
        "", "null", '{"cosigners":"x"}', '{"cosigners":[{"component_key_id":7}]}',
      ]],
      ["/policy/context", () => client().getPolicyContext(), [
        "", "null", "[]", '{"rules_version":"1"}', '{"networks":"x"}', '{"assets":[{"asset_id":-1}]}',
        '{"assets":[{"decimals":"6"}]}',
      ]],
      ["/policy/default", () => client().getDefaultPolicy(), [
        "", "null", "[]", '{"document":{}}', '{"sha256":7}',
      ]],
      ["/policy/keys", () => client().getKeyPolicy(fakeAddress(9)), [
        "", "null", '{"source":5}', '{"snapshot_sha256":[]}',
      ]],
      ["/assets/lookup", () => client().lookupAsset("testnet", 12345), [
        "", "null", "[]", '{"asset":"x"}', '{"asset":{"total":18446744073709551615}}',
        '{"asset":{"asset_id":"12345"}}', '{"asset":{"default_frozen":"false"}}',
      ]],
      ["DELETE /admin/keys", () => client().deleteKey(fakeAddress(9)), [
        "", "null", "[]", '"done"',
      ]],
      ["/sign/cancel", () => client().cancelSignRequest("sdk-test"), [
        "", "null", "[]", '{"state":5}',
      ]],
      ["/plan", () => client().planGroup([txn]), [
        "", "null", '{"transactions":"x"}', '{"mutations":{"fees_modified":"x"}}',
      ]],
    ];
    for (const [path, call, bodies] of cases) {
      for (const body of bodies) {
        it(`${path} answering ${JSON.stringify(body)} is a plain error`, async () => {
          answerRaw(body);
          await assert.rejects(call(), plain);
        });
      }
    }

    it("an unreadable /status does not stop an approval request", async () => {
      // The approval-wait discovery is best-effort: the request falls back to
      // its default timeout and is posted.
      answerRaw('{"key_count":"x"}');
      mockFetch.mockImplementationOnce(signerFetch());
      const result = await client().signRequests(signEntries(txn));
      assert.equal(result.signed?.length, 1);
      assert.equal(mockFetch.mock.calls.at(-1)?.[0], "http://localhost:11270/sign");
    });

    it("/status reads null and missing fields as their zero values", async () => {
      answerRaw('{"state":null,"key_count":null,"signer_locked":null,"rotating":[{"account":"A","stage":null,"recovery":{"active":null}}]}');
      const status = await client().getStatus();
      assert.equal(status.state, "");
      assert.equal(status.keyCount, 0);
      assert.equal(status.signerLocked, false);
      assert.equal(status.rotating?.[0].stage, undefined, "a null stage is left out, not stage 0");
      assert.equal(status.rotating?.[0].cached_entries, 0);
      assert.equal(status.rotating?.[0].recovery?.active, false);
    });

    it("/keytypes reads a creation parameter's uint64 bounds above 2^53, rounded", async () => {
      // A generic LogicSig template may declare any uint64 bound. The SDK only
      // reports it, so a bound JSON.parse rounds does not make the list
      // unreadable.
      answerRaw('{"key_types":[{"key_type":"example.generic.v1","creation_params":['
        + '{"name":"amount","type":"uint64","min":9007199254740993,"max":18446744073709551615}]}]}');
      const types = await client().listKeyTypes();
      assert.equal(types.length, 1, "the key type list is read");
      assert.equal(types[0].creationParams?.[0].max, 2 ** 64, "max is 2^64 - 1 as JSON.parse rounds it");
      assert.equal(types[0].creationParams?.[0].min, 2 ** 53, "min is 2^53 + 1 as JSON.parse rounds it");
      // Every other uint64 is still read exactly.
      answerRaw('{"keyset_revision":9007199254740993}');
      await assert.rejects(client().getStatus(), plain);
    });

    it("a 200 from /admin/generate or DELETE /admin/keys drops the key cache, whatever its body", async () => {
      // The signer may have created or deleted the key even when its answer
      // cannot be read or is refused, so the next listKeys() asks it again.
      const keysAnswer = (address: string) => JSON.stringify({ keys: [{ address, key_type: "native.ed25519" }] });
      const mutations: Array<[string, (signer: SignerClient) => Promise<unknown>, string]> = [
        ["/admin/generate", (signer) => signer.generateKey("native.ed25519"), ""],
        ["/admin/generate", (signer) => signer.generateKey("native.ed25519"), '{"address":5}'],
        ["/admin/generate", (signer) => signer.generateKey("native.ed25519"), "{}"],
        ["DELETE /admin/keys", (signer) => signer.deleteKey(fakeAddress(9)), ""],
        ["DELETE /admin/keys", (signer) => signer.deleteKey(fakeAddress(9)), "[]"],
        ["DELETE /admin/keys", (signer) => signer.deleteKey(fakeAddress(9)), "null"],
      ];
      for (const [path, mutate, body] of mutations) {
        const signer = client();
        answerRaw(keysAnswer(fakeAccount(6)));
        await signer.listKeys(true);
        answerRaw(body);
        await assert.rejects(mutate(signer), SignerError, `${path} answering ${JSON.stringify(body)} is refused`);
        answerRaw(keysAnswer(fakeAccount(7)));
        assert.deepEqual(
          (await signer.listKeys()).map((key) => key.address),
          [fakeAccount(7)],
          `after ${path} answering ${JSON.stringify(body)}, listKeys() asks the signer again`,
        );
      }
    });

    it("/admin/generate refuses an answer without an address", async () => {
      for (const body of ["{}", '{"key_type":"native.ed25519"}', '{"address":null,"key_type":"native.ed25519"}']) {
        answerRaw(body);
        await assert.rejects(client().generateKey("native.ed25519"), (error: unknown) => {
          assert.ok(error instanceof SignerError, String(error));
          assert.equal((error as Error).message, "Key generation response missing address");
          return true;
        });
      }
    });

    it("DELETE /admin/keys takes the signer's empty answer, and reads none of its fields", async () => {
      answerRaw("{}");
      assert.equal(await client().deleteKey(fakeAddress(9)), undefined);
      answerRaw('{"extra":1}');
      assert.equal(await client().deleteKey(fakeAddress(9)), undefined);
    });

    it("/plan reads only the snake_case keys of the report", async () => {
      // A report with camelCase keys alone reports nothing the Go SDK reads,
      // so the raised fee is an unreported change.
      mockFetch.mockImplementationOnce(signerFetch({
        feeRaise: { 0: 500 },
        tamper: (body) => {
          body.mutations = { feesModified: [0], totalFeesDelta: 500, originalCount: 1, finalCount: 1 };
        },
      }));
      await assert.rejects(client().planGroup([txn]), /verify signer plan: mutation original_count 0 does not match request count 1/);
      mockFetch.mockImplementationOnce(signerFetch({ feeRaise: { 0: 500 } }));
      const plan = await client().planGroup([txn]);
      assert.equal(plan.mutations?.totalFeesDelta, 500);
      assert.deepEqual(plan.mutations?.feesModified, [0]);
    });

    describe("/keys addresses", () => {
      const real = fakeAccount(5);
      const keys = (...addresses: unknown[]) => JSON.stringify({
        keys: addresses.map((address) => ({ address, key_type: "native.ed25519" })),
      });
      const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
      const last = BASE32.indexOf(real[real.length - 1]);
      const misspelled = real.slice(0, -1) + BASE32[(last & ~3) | ((last + 1) & 3)];

      it("refuses the whole answer when a record holds an alternate spelling of an address", async () => {
        assert.notEqual(misspelled, real);
        assert.ok(algosdk.isValidAddress(misspelled), "algosdk reads the alternate spelling as the address");
        const signer = client();
        answerRaw(keys(fakeAccount(6)));
        await signer.listKeys(true);
        answerRaw(keys(fakeAccount(7), misspelled));
        await assert.rejects(signer.listKeys(true), (error: unknown) => {
          assert.ok(error instanceof SignerError, String(error));
          assert.equal(
            (error as Error).message,
            `Server returned a malformed response: key 1 address "${misspelled}" is a non-canonical spelling of address ${real}`,
          );
          return true;
        });
        // The refused answer left the keys already read in place.
        assert.deepEqual((await signer.listKeys()).map((key) => key.address), [fakeAccount(6)]);
      });

      it("keeps a Witness Key ID, a placeholder and an empty address as sent", async () => {
        const witnessId = "ROGAFDACF7ASC3EMZRWNKVM73NXHO4P6O4EB7ZXWER37SM63BMFQ";
        const placeholder = "BOUNDEDADDR000000000000000000000000000000000000000000000";
        answerRaw(keys(real, witnessId, placeholder, "", null));
        const listed = await client().listKeys(true);
        assert.deepEqual(listed.map((key) => key.address), [real, witnessId, placeholder, "", ""]);
      });
    });
  });
});

describe("encoding utilities", () => {
  describe("bytesToHex", () => {
    it("converts Uint8Array to hex string", () => {
      const bytes = new Uint8Array([0, 1, 255, 16, 171]);
      assert.equal(bytesToHex(bytes), "0001ff10ab");
    });

    it("handles empty array", () => {
      assert.equal(bytesToHex(new Uint8Array([])), "");
    });
  });

  describe("hexToBytes", () => {
    it("converts hex string to Uint8Array", () => {
      const hex = "0001ff10ab";
      const bytes = hexToBytes(hex);
      assert.deepEqual(bytes, new Uint8Array([0, 1, 255, 16, 171]));
    });

    it("handles empty string", () => {
      assert.deepEqual(hexToBytes(""), new Uint8Array([]));
    });

    it("rejects invalid hex", () => {
      assert.throws(() => hexToBytes("zz"), SignerError);
    });

    it("rejects odd-length hex", () => {
      assert.throws(() => hexToBytes("abc"), SignerError);
    });
  });

  describe("signedGroupFromHex", () => {
    it("decodes each entry to bytes, in order", () => {
      assert.deepEqual(signedGroupFromHex(["0102", "", "deadbeef"]), [
        new Uint8Array([1, 2]),
        new Uint8Array([]),
        new Uint8Array([0xde, 0xad, 0xbe, 0xef]),
      ]);
    });

    it("names the entry that is not hex", () => {
      assert.throws(() => signedGroupFromHex(["0102", "zz"]), /signed transaction 2 is invalid hex/);
    });
  });

  describe("bytesToBase64", () => {
    it("encodes a large group without exceeding the argument-spread limit", () => {
      // ~32 KB: would overflow String.fromCharCode(...bytes) in the browser
      // fallback if not chunked. Verify it round-trips.
      const bytes = new Uint8Array(16 * 2048).fill(0xab);
      const decoded = Buffer.from(bytesToBase64(bytes), "base64");
      assert.equal(decoded.length, 16 * 2048);
    });
  });
});

describe("loadConfig", () => {
  it("returns defaults when no config file", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aplane-test-"));
    try {
      const config = loadConfig(tmpDir);
      assert.equal(config.network, "testnet");
      assert.equal(config.theme, "auto");
    } finally {
      fs.rmSync(tmpDir, { recursive: true });
    }
  });

  // config.yaml is read as apshell reads it: every field apshell knows is
  // accepted, and any other, the retired signer routing included, is refused
  // as an unknown field with apshell's words.
  for (const [name, body, unknown] of [
    ["apshell's fields", "network: testnet\nnetworks_allowed: [testnet]\ntheme: dark\nsigner_status_poll_interval: 10s\nnetworks:\n  testnet:\n    algod:\n      server: http://localhost:4001\n      token: t\n", ""],
    ["endpoint routing", "endpoint:\n  ssh:\n    host: signer.example.com\n", "endpoint"],
    ["ssh routing", "ssh:\n  host: signer.example.com\n", "ssh"],
    ["signer_port routing", "network: testnet\nsigner_port: 11270\n", "signer_port"],
    ["top-level algod", "algod:\n  testnet:\n    server: http://localhost:4001\n", "algod"],
    ["another unknown field", "network: testnet\nfoo: 1\n", "foo"],
    ["the retired schema_version", "schema_version: 1\nnetwork: testnet\n", "schema_version"],
    ["an unknown network setting", "networks:\n  testnet:\n    indexer:\n      server: http://localhost:8980\n", "indexer"],
    ["an unknown algod setting", "networks:\n  testnet:\n    algod:\n      server: http://localhost:4001\n      headers: {}\n", "headers"],
  ] as const) {
    it(`reads config.yaml as apshell does: ${name}`, () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aplane-test-"));
      try {
        fs.writeFileSync(path.join(tmpDir, "config.yaml"), body);
        if (!unknown) {
          assert.equal(loadConfig(tmpDir).theme, "dark");
          return;
        }
        assert.throws(
          () => loadConfig(tmpDir),
          { message: `config field "${unknown}" is unknown or no longer supported; remove it from the file` },
        );
      } finally {
        fs.rmSync(tmpDir, { recursive: true });
      }
    });
  }

  it("rejects malformed YAML", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aplane-test-"));
    try {
      fs.writeFileSync(
        path.join(tmpDir, "config.yaml"),
        "network: ["
      );
      assert.throws(() => loadConfig(tmpDir), /failed to parse config.yaml/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true });
    }
  });
});

describe("loadClientEndpointRegistry", () => {
  function fixtureDir(name: string): string {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aplane-endpoints-"));
    fs.copyFileSync(
      path.join("..", "contracts", "clientconfig", name),
      path.join(tmpDir, "endpoints.yaml"),
    );
    return tmpDir;
  }

  it("loads the shared valid fixture", () => {
    const tmpDir = fixtureDir("valid.yaml");
    try {
      const registry = loadClientEndpointRegistry(tmpDir);
      assert.equal(resolveClientEndpoint(registry).alias, "primary");
      assert.equal(registry.endpoints.primary.url, "ssh://signer.example.com:2222");
      assert.equal(
        registry.endpoints.primary.identityFile,
        path.join(tmpDir, ".ssh", "primary"),
      );
      assert.equal(registry.endpoints["cosigner.qa"].url, "ssh://cosigner.example.com");
      assert.equal(
        registry.endpoints["cosigner.qa"].identityFile,
        path.join(tmpDir, "credentials", "cosigner"),
      );
      assert.equal(
        registry.endpoints["cosigner.qa"].knownHostsPath,
        path.join(tmpDir, ".ssh", "known_hosts"),
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true });
    }
  });

  for (const fixture of [
    "invalid_default_field.yaml",
    "invalid_identity_file_type.yaml",
    "invalid_multiple_signers.yaml",
    "invalid_remote_http.yaml",
    "invalid_loopback_http.yaml",
    "invalid_https.yaml",
    "invalid_schema_version_float.yaml",
    "invalid_ssh_port_zero.yaml",
    "invalid_unknown_field.yaml",
    "invalid_unknown_tag.yaml",
    "invalid_retired_port_fields.yaml",
  ]) {
    it(`rejects ${fixture}`, () => {
      const tmpDir = fixtureDir(fixture);
      try {
        assert.throws(() => loadClientEndpointRegistry(tmpDir));
      } finally {
        fs.rmSync(tmpDir, { recursive: true });
      }
    });
  }

  for (const [fixture, message] of [
    ["invalid_self_signer.yaml", 'endpoint "primary": url "self" is not supported'],
    ["invalid_self_cosigner.yaml", 'endpoint "cosigner": url "self" is not supported'],
    ["invalid_13_cosigner_endpoints.yaml", "configures 13 cosigner endpoints; maximum is 12"],
    ["invalid_v2_published_cosigners.yaml", "published_cosigners"],
    ["invalid_default_field.yaml", 'endpoints.yaml contains unknown field "default"'],
  ]) {
    it(`rejects ${fixture} for the expected reason`, () => {
      const tmpDir = fixtureDir(fixture);
      try {
        assert.throws(() => loadClientEndpointRegistry(tmpDir), (error: unknown) =>
          error instanceof Error && error.message.includes(message),
        );
      } finally {
        fs.rmSync(tmpDir, { recursive: true });
      }
    });
  }

  for (const fixture of [
    "valid_12_cosigner_endpoints.yaml",
  ]) {
    it(`accepts ${fixture}`, () => {
      const tmpDir = fixtureDir(fixture);
      try {
        const registry = loadClientEndpointRegistry(tmpDir);
        assert.equal(registry.schemaVersion, 2);
        if (fixture === "valid_12_cosigner_endpoints.yaml") {
          assert.equal(Object.keys(registry.endpoints).length, 12);
        }
      } finally {
        fs.rmSync(tmpDir, { recursive: true });
      }
    });
  }

  for (const [fixture, message] of [
    ["invalid_schema_version_missing.yaml", "endpoints.yaml schema_version = 0, want 2"],
    ["invalid_schema_version_zero.yaml", "endpoints.yaml schema_version = 0, want 2"],
    ["invalid_schema_version_null.yaml", "endpoints.yaml schema_version = null, want 2"],
    ["invalid_schema_version_float.yaml", "endpoints.yaml schema_version = 2.0, want 2"],
    ["invalid_schema_version_one.yaml", "endpoints.yaml schema_version = 1, want 2"],
    ["invalid_v1_published_cosigners.yaml", "endpoints.yaml schema_version = 1, want 2"],
  ]) {
    it(`requires schema_version 2 (${fixture})`, () => {
      const tmpDir = fixtureDir(fixture);
      try {
        assert.throws(() => loadClientEndpointRegistry(tmpDir), (error: unknown) =>
          error instanceof Error && error.message.includes(message),
        );
      } finally {
        fs.rmSync(tmpDir, { recursive: true });
      }
    });
  }

  it("derives the signer default and the default client identity", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aplane-endpoints-"));
    try {
      fs.writeFileSync(
        path.join(tmpDir, "endpoints.yaml"),
        "schema_version: 2\nendpoints:\n" +
        "  main:\n    role: signer\n    url: ssh://localhost\n" +
        "  qa:\n    role: cosigner\n    url: ssh://127.0.0.1:2222\n",
      );
      const registry = loadClientEndpointRegistry(tmpDir);
      for (const alias of ["main", "qa"]) {
        assert.equal(
          registry.endpoints[alias].identityFile,
          path.join(tmpDir, ".ssh", "id_ed25519"),
        );
        assert.equal(
          registry.endpoints[alias].knownHostsPath,
          path.join(tmpDir, ".ssh", "known_hosts"),
        );
      }
      assert.equal(resolveClientEndpoint(registry).alias, "main");
      assert.equal(resolveClientEndpoint(registry, "qa").endpoint.role, "cosigner");
    } finally {
      fs.rmSync(tmpDir, { recursive: true });
    }
  });
});

describe("requestEnrollment", () => {
  // The signer answers at once: queued for the operator (pending) or already
  // enrolled. Either way the fingerprint must be the authenticating key's.
  it("parses pending and enrolled replies for the authenticating key", () => {
    const fp = "SHA256:abc";
    assert.deepEqual(parseEnrollmentReply(`pending ${fp}`, fp), { fingerprint: fp, pending: true });
    assert.deepEqual(parseEnrollmentReply(`enrolled ${fp}`, fp), { fingerprint: fp, pending: false });
    assert.throws(() => parseEnrollmentReply("pending SHA256:other", fp), /this client authenticated with SHA256:abc/);
    for (const reply of ["enrolled ", `ok ${fp}`, ""]) {
      assert.throws(() => parseEnrollmentReply(reply, fp), /Unexpected enrollment response/);
    }
  });

  it("rejects missing known_hosts path locally", async () => {
    await assert.rejects(
      requestEnrollment("signer.example.com", "~/aplane/apclient/.ssh/id_ed25519"),
      { message: /known_hosts path is required/ },
    );
  });

  it("rejects bad labels before any network activity", async () => {
    for (const label of ["x".repeat(65), "two\nlines", " padded", "tab\tbed"]) {
      await assert.rejects(
        requestEnrollment("signer.example.com", "/nonexistent/key", {
          knownHostsPath: "/nonexistent/known_hosts",
          label,
        }),
        { message: /enrollment label/ },
      );
    }
  });

  it("closes a stalled SSH handshake at the setup deadline", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aplane-token-timeout-"));
    const sockets = new Set<net.Socket>();
    const server = net.createServer((socket) => {
      sockets.add(socket);
      socket.on("close", () => sockets.delete(socket));
      socket.resume();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const { privateKey } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      privateKeyEncoding: { type: "pkcs1", format: "pem" },
      publicKeyEncoding: { type: "pkcs1", format: "pem" },
    });
    const keyPath = path.join(tmpDir, "id_rsa");
    fs.writeFileSync(keyPath, privateKey, { mode: 0o600 });

    try {
      await assert.rejects(
        requestEnrollment("127.0.0.1", keyPath, {
          sshPort: address.port,
          knownHostsPath: path.join(tmpDir, "known_hosts"),
          setupTimeout: 50,
        }),
        /timed out|timeout/i,
      );
      await waitForSocketsToClose(sockets);
      assert.equal(sockets.size, 0);
    } finally {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(tmpDir, { recursive: true });
    }
  });

  it("fails when the peer closes before the handshake completes", async () => {
    await withEarlyClosingSSHPeer("aplane-token-early-close-", async (port, keyPath, knownHostsPath) => {
      await assert.rejects(
        settlesWithin(
          requestEnrollment("127.0.0.1", keyPath, { sshPort: port, knownHostsPath, setupTimeout: 60_000 }),
          2_000,
        ),
        /closed before setup completed/,
      );
    });
  });
});

describe("requestEnrollmentFromEnv", () => {
  it("rejects removed host routing options at runtime", async () => {
    await assert.rejects(
      requestEnrollmentFromEnv({
        host: "signer.example.com",
      } as unknown as Parameters<typeof requestEnrollmentFromEnv>[0]),
      { message: /option "host" was removed/ },
    );
  });

  it("selects a named SSH endpoint", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aplane-token-"));
    try {
      fs.writeFileSync(
        path.join(tmpDir, "endpoints.yaml"),
        "schema_version: 2\nendpoints:\n" +
        "  primary:\n    role: signer\n    url: ssh://signer.example.com\n" +
        "  qa:\n    role: cosigner\n    url: ssh://cosigner.example.com:2222\n" +
        "    identity_file: .ssh/qa\n",
      );
      await assert.rejects(
        requestEnrollmentFromEnv({ dataDir: tmpDir, endpoint: "qa" }),
        { message: /SSH key not found at .*qa/ },
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true });
    }
  });

  it("rejects non-SSH endpoints at registry load", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aplane-token-"));
    try {
      fs.writeFileSync(
        path.join(tmpDir, "endpoints.yaml"),
        "schema_version: 2\nendpoints:\n" +
        "  primary:\n    role: signer\n    url: https://signer.example.com\n",
      );
      await assert.rejects(
        requestEnrollmentFromEnv({ dataDir: tmpDir }),
        { message: /unsupported url scheme "https"/ },
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true });
    }
  });
});

describe("buildSignRequests", () => {
  beforeEach(() => {
    mockFetch.mockReset();
  });

  const createMockTxn = (sender?: string) => fakePayment(41, 42, 1_000_000, sender);

  it("builds request with auth address", async () => {
    queueStatusResponse();
    mockFetch.mockImplementationOnce(signerFetch());

    const client = new SignerClient("http://localhost:11270");
    const mockTxn = createMockTxn() as Parameters<typeof client.signTransaction>[0];
    await client.signTransaction(mockTxn, fakeAccount(50));

    const capturedBody = JSON.parse(mockFetch.mock.calls[1][1].body);
    assert.match(capturedBody.request_id, /^sdk-[0-9a-f]{32}$/);
    assert.equal(capturedBody.requests.length, 1);
    assert.equal(capturedBody.requests[0].auth_address, fakeAccount(50));
    assert.notEqual(capturedBody.requests[0].txn_bytes_hex, undefined);
  });

  it("defaults auth address to sender", async () => {
    queueStatusResponse();
    mockFetch.mockImplementationOnce(signerFetch());

    const client = new SignerClient("http://localhost:11270");
    const mockTxn = createMockTxn(fakeAccount(77)) as Parameters<typeof client.signTransaction>[0];
    await client.signTransaction(mockTxn);

    const capturedBody = JSON.parse(mockFetch.mock.calls[1][1].body);
    assert.equal(capturedBody.requests[0].auth_address, fakeAccount(77));
  });

  it("includes lsig args as hex", async () => {
    queueStatusResponse();
    mockFetch.mockImplementationOnce(signerFetch());

    const client = new SignerClient("http://localhost:11270");
    const mockTxn = createMockTxn(fakeLogicSigAccount(78)) as Parameters<typeof client.signTransaction>[0];
    await client.signTransaction(mockTxn, fakeLogicSigAccount(78), {
      preimage: new Uint8Array([0x73, 0x65, 0x63, 0x72, 0x65, 0x74]),
    });

    const capturedBody = JSON.parse(mockFetch.mock.calls[1][1].body);
    assert.notEqual(capturedBody.requests[0].lsig_args, undefined);
    assert.equal(capturedBody.requests[0].lsig_args.preimage, "736563726574");
  });

  // Audit finding 22: args keyed under an address no position signs with were
  // dropped without a word.
  it("sends lsig args for the sender when no auth address is given", async () => {
    const mockTxn = createMockTxn();
    for (const authAddress of [undefined, ""]) {
      const client = new SignerClient("http://localhost:11270");
      mockFetch.mockReset();
      queueStatusResponse();
      mockFetch.mockImplementationOnce(signerFetch());
      await client.signTransaction(mockTxn, authAddress, { preimage: new Uint8Array([0x73]) });

      const request = JSON.parse(mockFetch.mock.calls.at(-1)?.[1].body).requests[0];
      assert.equal(request.auth_address, mockTxn.sender.toString());
      assert.deepEqual(request.lsig_args, { preimage: "73" });
    }
  });

  it("rejects lsig args no position matches", async () => {
    const client = new SignerClient("http://localhost:11270");
    const mockTxn = createMockTxn();
    const stray = { [fakeAddress(79)]: { preimage: new Uint8Array([0x73]) } };
    const unmatched = /no transaction in the request has auth address/;

    await assert.rejects(client.signTransactions([mockTxn], undefined, stray), unmatched);
    await assert.rejects(client.planGroup([mockTxn], undefined, stray), unmatched);
    assert.equal(mockFetch.mock.calls.length, 0);
  });

  // Args keyed under the sender of a rekeyed account would be sent with no
  // position, and the signature made without them.
  it("matches lsig args to the authorizer, not a rekeyed sender", () => {
    const client = new SignerClient("http://localhost:11270");
    const sender = fakeAccount(41); // S, rekeyed
    const passthroughKey = fakeAccount(45); // K, signed position 1 for S
    const lsig = fakeLogicSigAccount(7); // L, signs position 2 for S
    const grouped = algosdk.assignGroupID([
      fakePayment(41, 42, 1, sender),
      fakePayment(41, 43, 2, sender),
    ]);
    // Position 1 was signed by K on S's behalf, so its signed bytes name K.
    // (Signed by S itself, S would be that position's authorizer and a key
    // under S would rightly match it.)
    const presigned = authorize(grouped[0], passthroughKey);
    assert.equal(presigned.sgnr?.toString(), passthroughKey);
    const passthrough = { 0: algosdk.encodeMsgpack(presigned) };
    const auths = [null, lsig];
    const args = { preimage: new Uint8Array([0x73]) };
    const unmatched = /no transaction in the request has auth address/;
    const build = (map: Record<string, unknown>) =>
      (client as any).buildSignRequestBody(grouped, auths, map, passthrough, undefined, false);

    assert.throws(() => build({ [sender]: args }), unmatched);
    // The same without the passthrough: a sign position's sender is not its
    // authorizer.
    assert.throws(
      () => (client as any).buildSignRequestBody([grouped[1]], [lsig], { [sender]: args }),
      unmatched,
    );

    // Keyed under the authorizer, the args are sent with its position.
    let body = build({ [lsig]: args });
    assert.deepEqual(body.requests[1].lsig_args, { preimage: "73" });
    assert.equal(body.requests[0].lsig_args, undefined);
    // Keyed under the passthrough's signer, they are accepted and not sent:
    // one map serves the call where K signs and this one.
    body = build({ [passthroughKey]: args, [lsig]: args });
    assert.deepEqual(Object.keys(body.requests[0]), ["signed_txn_hex"]);
  });

  it("ignores lsig args entries with no args", () => {
    const client = new SignerClient("http://localhost:11270");
    const mockTxn = createMockTxn();
    const sender = mockTxn.sender.toString();
    const body = (client as any).buildSignRequestBody([mockTxn], [sender], {
      [fakeAddress(79)]: undefined,
      [fakeAddress(80)]: {},
    });
    assert.equal(body.requests[0].lsig_args, undefined);
  });

  // One args map serves every call over a group: the plan with a foreign
  // position, and the final signing once that position came back signed.
  it("accepts a reused lsig args map", async () => {
    const client = new SignerClient("http://localhost:11270");
    const grouped = algosdk.assignGroupID([fakePayment(41, 42), fakePayment(43, 44)]);
    const first = grouped[0].sender.toString();
    const second = grouped[1].sender.toString();
    const args = {
      [first]: { preimage: new Uint8Array([1]) },
      [second]: { preimage: new Uint8Array([2]) },
    };

    const planBody = (client as any).buildSignRequestBody(grouped, [first, null], args);
    assert.deepEqual(planBody.requests[0].lsig_args, { preimage: "01" });
    assert.equal(planBody.requests[1].lsig_args, undefined);

    const signedSecond = hexToBytes(signedHex(grouped[1]));
    const cases: Array<[string, any[], Array<string | null>]> = [
      ["auth address given", grouped, [first, second]],
      ["sender of the slot", grouped, [first, null]],
      ["only the signed bytes", [grouped[0], null], [first, null]],
    ];
    for (const [name, txns, auths] of cases) {
      const body = (client as any).buildSignRequestBody(
        txns, auths, args, { 1: signedSecond }, undefined, false,
      );
      assert.deepEqual(body.requests[0].lsig_args, { preimage: "01" }, name);
      assert.deepEqual(Object.keys(body.requests[1]), ["signed_txn_hex"], name);
    }

    queueStatusResponse();
    mockFetch.mockImplementationOnce(signerFetch());
    const signed = await client.signTransactions(
      grouped, [first, second], args, { 1: signedSecond },
    );
    assert.deepEqual(signed[1], signedSecond);
  });
});

describe("preparedGroupToSignRequests", () => {
  const createMockTxn = (sender = "SENDER_ADDRESS") => ({
    sender: { toString: () => sender },
    toByte: () => new Uint8Array([1, 2, 3]),
  });

  it("builds sign-mode requests", () => {
    const requests = preparedGroupToSignRequests({
      transactions: [{
        transaction: createMockTxn() as any,
        authAddress: "AUTH_ADDR",
        lsigArgs: {
          preimage: new Uint8Array([0x73, 0x65, 0x63, 0x72, 0x65, 0x74]),
        },
        appCallInfo: {
          mode: "abi",
          method: "do(uint64)void",
        },
      }],
    });

    assert.equal(requests.length, 1);
    assert.equal(requests[0].txn_bytes_hex, "5458010203");
    assert.equal(requests[0].auth_address, "AUTH_ADDR");
    assert.equal(requests[0].lsig_args?.preimage, "736563726574");
    assert.equal(requests[0].app_call_info?.method, "do(uint64)void");
  });

  it("builds foreign-mode requests", () => {
    const requests = preparedGroupToSignRequests({
      transactions: [{
        transaction: createMockTxn() as any,
        lsigResources: { programBytes: 1612, argumentBytes: 1423, maxOpcodeCost: 20000 },
      }],
    });

    assert.equal(requests.length, 1);
    assert.equal(requests[0].txn_bytes_hex, "5458010203");
    assert.equal(requests[0].auth_address, undefined);
    assert.equal(requests[0].lsig_resources?.program_bytes, 1612);
  });

  it("builds passthrough requests", () => {
    const requests = preparedGroupToSignRequests({
      transactions: [{
        signedTransaction: new Uint8Array(Buffer.from("signed-txn")),
        lsigResources: { programBytes: 1612, argumentBytes: 1423, maxOpcodeCost: 20000 },
      }],
    });

    assert.deepEqual(requests, [{
      signed_txn_hex: Buffer.from("signed-txn").toString("hex"),
      lsig_resources: {
        program_bytes: 1612,
        argument_bytes: 1423,
        max_opcode_cost: 20000,
      },
    }]);
  });

  it("refuses a pre-signed transaction that is not bytes, naming its position", () => {
    const signed = Buffer.from("signed-txn");
    for (const [value, kind] of [
      [signed.toString("base64"), "a string"],
      [signed.toString("hex"), "a string"],
      [[...signed], "an array"],
    ] as Array<[unknown, string]>) {
      assert.throws(
        () => preparedGroupToSignRequests({
          transactions: [
            { transaction: createMockTxn() as any, authAddress: "AUTH_ADDR" },
            { signedTransaction: value as Uint8Array },
          ],
        }),
        { message: `prepared transaction 1: signedTransaction must be signed transaction bytes (a Uint8Array), not ${kind}` },
      );
    }
  });

  it("reads an empty pre-signed transaction as none", () => {
    const requests = preparedGroupToSignRequests({
      transactions: [{
        transaction: createMockTxn() as any,
        authAddress: "AUTH_ADDR",
        signedTransaction: new Uint8Array(0),
      }],
    });
    assert.equal(requests[0].signed_txn_hex, undefined);
    assert.equal(requests[0].auth_address, "AUTH_ADDR");
  });

  it("rejects authorization hints in sign and passthrough modes", () => {
    assert.throws(
      () => preparedGroupToSignRequests({
        transactions: [{
          transaction: createMockTxn() as any,
          authAddress: "AUTH_ADDR",
          pqScheme: "f1",
        }],
      }),
      /pqScheme is allowed only for foreign transactions/,
    );
    assert.throws(
      () => preparedGroupToSignRequests({
        transactions: [{
          transaction: createMockTxn() as any,
          authAddress: "AUTH_ADDR",
          lsigResources: { programBytes: 1612, argumentBytes: 1423, maxOpcodeCost: 20000 },
        }],
      }),
      /lsigResources is allowed only for foreign or passthrough transactions/,
    );
    assert.throws(
      () => preparedGroupToSignRequests({
        transactions: [{
          signedTransaction: new Uint8Array(Buffer.from("signed-txn")),
          pqScheme: "f1",
        }],
      }),
      /pqScheme is allowed only for foreign transactions/,
    );
  });

  it("rejects empty groups", () => {
    assert.throws(
      () => preparedGroupToSignRequests({ transactions: [] }),
      /prepared group is empty/,
    );
  });
});

describe("fromEnv", () => {
  it("throws when no default endpoint is configured", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aplane-test-"));
    try {
      await assert.rejects(
        SignerClient.fromEnv({ dataDir: tmpDir }),
        { message: /no default signer endpoint/ },
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true });
    }
  });

  it("connects a named endpoint with its own SSH identity", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aplane-test-"));
    try {
      fs.writeFileSync(
        path.join(tmpDir, "endpoints.yaml"),
        "schema_version: 2\nendpoints:\n" +
        "  primary:\n    role: signer\n    url: ssh://signer.example.com/\n" +
        "  qa:\n    role: cosigner\n    url: ssh://127.0.0.1:1/\n    identity_file: keys/qa\n",
      );
      // The key is the only credential, so a missing identity file is the
      // first failure.
      await assert.rejects(
        SignerClient.fromEnv({ dataDir: tmpDir, endpoint: "qa", timeout: 7000 }),
        { message: new RegExp(`SSH key not found at .*${path.join("keys", "qa")}`) },
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true });
    }
  });

  it("forwards maxFeeIncrease to the connection", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aplane-ts-fee-"));
    const original = SignerClient.connectSsh;
    let forwarded: any;
    (SignerClient as any).connectSsh = async (_host: string, _key: string, options: any) => {
      forwarded = options;
      return new SignerClient("http://localhost:11270", undefined, null, options);
    };
    try {
      fs.writeFileSync(
        path.join(tmpDir, "endpoints.yaml"),
        "schema_version: 2\nendpoints:\n" +
        "  primary:\n    role: signer\n    url: ssh://signer.example.com/\n    identity_file: key\n",
      );
      fs.writeFileSync(path.join(tmpDir, "key"), "dummy-private-key");
      const client = await SignerClient.fromEnv({ dataDir: tmpDir, maxFeeIncrease: 250_000 });
      assert.equal(forwarded.maxFeeIncrease, 250_000);
      assert.strictEqual(client.maxFeeIncrease, 250_000);
    } finally {
      (SignerClient as any).connectSsh = original;
      fs.rmSync(tmpDir, { recursive: true });
    }
  });

  for (const [fixture, message] of [
    ["invalid_self_signer.yaml", 'endpoint "primary": url "self" is not supported'],
    ["invalid_self_cosigner.yaml", 'endpoint "cosigner": url "self" is not supported'],
  ]) {
    it(`rejects ${fixture} before connecting`, async () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aplane-test-"));
      try {
        fs.copyFileSync(
          path.join("..", "contracts", "clientconfig", fixture),
          path.join(tmpDir, "endpoints.yaml"),
        );
        await assert.rejects(SignerClient.fromEnv({ dataDir: tmpDir }), (error: unknown) =>
          error instanceof Error && error.message.includes(message),
        );
      } finally {
        fs.rmSync(tmpDir, { recursive: true });
      }
    });
  }
});

describe("connectSsh", () => {
  it("rejects missing knownHostsPath at method entry", async () => {
    await assert.rejects(
      SignerClient.connectSsh("example.com", "~/aplane/apclient/.ssh/id_ed25519"),
      { message: /known_hosts path is required/ },
    );
  });

  it("closes a stalled SSH handshake at the setup deadline", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aplane-ssh-timeout-"));
    const sockets = new Set<net.Socket>();
    const server = net.createServer((socket) => {
      sockets.add(socket);
      socket.on("close", () => sockets.delete(socket));
      socket.resume();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const { privateKey } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      privateKeyEncoding: { type: "pkcs1", format: "pem" },
      publicKeyEncoding: { type: "pkcs1", format: "pem" },
    });
    const keyPath = path.join(tmpDir, "id_rsa");
    fs.writeFileSync(keyPath, privateKey, { mode: 0o600 });

    try {
      await assert.rejects(
        SignerClient.connectSsh("127.0.0.1", keyPath, {
          sshPort: address.port,
          knownHostsPath: path.join(tmpDir, "known_hosts"),
          sshSetupTimeout: 50,
        }),
        /timed out|timeout/i,
      );
      await waitForSocketsToClose(sockets);
      assert.equal(sockets.size, 0);
    } finally {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(tmpDir, { recursive: true });
    }
  });

  it("fails when the peer closes before the handshake completes", async () => {
    await withEarlyClosingSSHPeer("aplane-ssh-early-close-", async (port, keyPath, knownHostsPath) => {
      await assert.rejects(
        settlesWithin(
          SignerClient.connectSsh("127.0.0.1", keyPath, {
            sshPort: port,
            knownHostsPath,
            sshSetupTimeout: 60_000,
          }),
          2_000,
        ),
        /closed before setup completed/,
      );
    });
  });

  it("cancels a stalled SSH handshake and closes its socket", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aplane-ssh-cancel-"));
    const sockets = new Set<net.Socket>();
    const server = net.createServer((socket) => {
      sockets.add(socket);
      socket.on("close", () => sockets.delete(socket));
      socket.resume();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const { privateKey } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      privateKeyEncoding: { type: "pkcs1", format: "pem" },
      publicKeyEncoding: { type: "pkcs1", format: "pem" },
    });
    const keyPath = path.join(tmpDir, "id_rsa");
    fs.writeFileSync(keyPath, privateKey, { mode: 0o600 });
    const controller = new AbortController();

    try {
      const connecting = SignerClient.connectSsh("127.0.0.1", keyPath, {
        sshPort: address.port,
        knownHostsPath: path.join(tmpDir, "known_hosts"),
        sshSetupTimeout: 1_000,
        signal: controller.signal,
      });
      controller.abort();
      await assert.rejects(connecting, /SSH setup canceled/);
      await waitForSocketsToClose(sockets);
      assert.equal(sockets.size, 0);
    } finally {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(tmpDir, { recursive: true });
    }
  });
});

describe("sign return format", () => {
  const createMockTxn = () => fakePayment();

  beforeEach(() => {
    mockFetch.mockReset();
  });

  it("signTransactions returns one signed transaction of bytes per entry", async () => {
    queueStatusResponse();
    mockFetch.mockImplementationOnce(signerFetch());

    const client = new SignerClient("http://localhost:11270");
    const txns = [fakePayment(41, 42), fakePayment(43, 44)];
    const result = await client.signTransactions(txns);

    assert.equal(result.length, 2);
    // Each slot signs its own transaction, changed only by the group ID the
    // signer assigned.
    result.forEach((item, index) => {
      assert.equal(Object.getPrototypeOf(item), Uint8Array.prototype);
      const signed = algosdk.decodeSignedTransaction(item);
      assert.notEqual(signed.txn.group, undefined);
      signed.txn.group = undefined;
      assert.deepEqual(signed.txn.toByte(), txns[index].toByte());
    });
  });

  it("signTransactions returns the resource dummies the signer appended as entries", async () => {
    queueStatusResponse();
    mockFetch.mockImplementationOnce(signerFetch({ dummies: 2 }));

    const client = new SignerClient("http://localhost:11270");
    const result = await client.signTransactions([fakePayment(41, 42)]);
    assert.equal(result.length, 3);
    for (const item of result) {
      algosdk.decodeSignedTransaction(item);
    }
  });

  it("signTransaction returns the whole signed group, the caller's transaction first", async () => {
    queueStatusResponse();
    mockFetch.mockImplementationOnce(signerFetch({ dummies: 2 }));

    const client = new SignerClient("http://localhost:11270");
    const txn = fakePayment(41, 42);
    const result = await client.signTransaction(txn);
    assert.equal(result.length, 3, "the appended dummies were dropped");
    const first = algosdk.decodeSignedTransaction(result[0]);
    assert.equal(first.txn.sender.toString(), txn.sender.toString());
    first.txn.group = undefined;
    assert.deepEqual(first.txn.toByte(), txn.toByte());
    for (const item of result.slice(1)) {
      assert.notEqual(algosdk.decodeSignedTransaction(item).lsig, undefined, "a dummy is signed by its program");
    }
  });

  it("signTransactions rejects empty transaction arrays locally", async () => {
    mockFetch.mockReset();
    const client = new SignerClient("http://localhost:11270");
    await assert.rejects(client.signTransactions([]), SignerError);
    assert.equal(mockFetch.mock.calls.length, 0);
  });

  it("planGroup uses SignerError for auth address length mismatch", async () => {
    const client = new SignerClient("http://localhost:11270");
    const mockTxn = createMockTxn() as Parameters<typeof client.planGroup>[0][0];
    await assert.rejects(client.planGroup([mockTxn], ["A", "B"]), SignerError);
  });
});

describe("boundedFeeCeiling", () => {
  const info = (contract: string, maxFee?: number): HostInfo => ({
    contract,
    baseSignatureArgLayout: { count: 1, maxSizes: [1280] },
    rekey: "refused",
    runtimeArgs: [],
    derivedArgs: [],
    argumentLayout: [],
    bounds: maxFee === undefined ? undefined : { spendEffects: [], maxFee, layer3Policy: "none" },
  });

  it("follows the contract", () => {
    assert.equal(boundedFeeCeiling(info("bounded2", 10_000)), 10_000);
    // A ceiling of zero is a ceiling, not an absent one.
    assert.equal(boundedFeeCeiling(info("bounded2", 0)), 0);
    assert.equal(boundedFeeCeiling(info("plain1")), undefined);
    assert.throws(() => boundedFeeCeiling(info("bounded2")), /has no bounds/);
    assert.throws(() => boundedFeeCeiling(info("plain1", 0)), /never has/);
    assert.throws(() => boundedFeeCeiling(info("bounded3", 1)), /not supported/);
  });
});

describe("resource dummy opcode cost", () => {
  // Exactly the opcodes the dummy program uses: the immediate bytes each takes
  // and its cost, which is 1 in every AVM version. None branches, so a program
  // built only from them is straight-line and the sum of its opcode costs is
  // the cost of every run. An opcode missing here fails the test rather than
  // being guessed at.
  const opcodes = new Map<number, { name: string; immediates: number; cost: number; fields?: Map<number, string> }>([
    [0x12, { name: "==", immediates: 0, cost: 1 }],
    [0x31, { name: "txn", immediates: 1, cost: 1, fields: new Map([[32, "RekeyTo"]]) }],
    [0x32, { name: "global", immediates: 1, cost: 1, fields: new Map([[3, "ZeroAddress"]]) }],
  ]);

  it("is derived from the program bytes", () => {
    // A version below 128 is a one-byte varuint.
    assert.equal(DUMMY_PROGRAM[0], 3, "dummy program version");
    let cost = 0;
    const listing: string[] = [];
    for (let pc = 1; pc < DUMMY_PROGRAM.length; ) {
      const op = opcodes.get(DUMMY_PROGRAM[pc]);
      assert.ok(op, `dummy program opcode 0x${DUMMY_PROGRAM[pc].toString(16)} at pc ${pc} has no cost in this test's table`);
      assert.ok(pc + 1 + op.immediates <= DUMMY_PROGRAM.length, `dummy program opcode ${op.name} at pc ${pc} is truncated`);
      let text = op.name;
      if (op.immediates === 1) {
        const field = op.fields?.get(DUMMY_PROGRAM[pc + 1]);
        assert.ok(field, `dummy program ${op.name} field ${DUMMY_PROGRAM[pc + 1]} at pc ${pc} is not in this test's table`);
        text += ` ${field}`;
      }
      listing.push(text);
      cost += op.cost;
      pc += 1 + op.immediates;
    }
    assert.equal(listing.join("; "), "txn RekeyTo; global ZeroAddress; ==");
    assert.equal(cost, DUMMY_OPCODE_COST);
  });

  // The signer plans one LogicSig declaring 39,999 with two dummies, not one:
  // counted at the program's real 3, one dummy leaves the group at 40,002,
  // over two transactions' 40,000, and two give 40,005 within three
  // transactions' 60,000. apsigner's planner tests pin the same case. The SDK
  // declares each dummy it hands back at /sign the same way, so the signer
  // re-plans the frozen group at the size it planned it.
  it("is what the cosigned dummy declaration counts", () => {
    const dummy = cosignedDummyLogicSigResources();
    assert.deepEqual(dummy, {
      programBytes: DUMMY_PROGRAM.length,
      argumentBytes: 0,
      maxOpcodeCost: DUMMY_OPCODE_COST,
    });
    const target = 39_999;
    const perTransaction = 20_000;
    const oneDummy = target + dummy.maxOpcodeCost;
    assert.equal(oneDummy, 40_002);
    assert.ok(oneDummy > 2 * perTransaction, "one dummy must be over two transactions' budget");
    const twoDummies = target + 2 * dummy.maxOpcodeCost;
    assert.equal(twoDummies, 40_005);
    assert.ok(twoDummies <= 3 * perTransaction, "two dummies must fit three transactions' budget");
  });
});

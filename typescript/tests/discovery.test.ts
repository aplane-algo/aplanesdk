// SPDX-License-Identifier: MIT
// Copyright (C) 2026 APlane Project LLC

// Cosigner discovery from endpoints.yaml: the Witness Key ID, the
// EndpointCosignerResolver's sweep, cache and choice, the default resolver of
// a client created from a data directory, and when the cosigned sequence
// resolves its targets.

import { describe, it, afterEach, beforeEach } from "node:test";
import assert from "node:assert/strict";
import {
  SignerClient,
  rememberDataDirOrigin,
  type CosignedCosignerResolver,
  type CosignedSignTarget,
} from "../src/client.js";
import {
  EndpointCosignerResolver,
  discoveryHooks,
  discoveryTiming,
  quoteLikeGo,
  type EndpointCosignerResolverOptions,
} from "../src/discovery.js";
import { witnessKeyId } from "../src/witness.js";
import {
  AuthenticationError,
  CosignerDiscoveryError,
  SignOutcomeUnknownError,
  SignerError,
  SignerUnavailableError,
  errorText,
  markLostAnswer,
} from "../src/errors.js";
import { markSshSetupFailure, type SshSetupFailure } from "../src/ssh.js";
import {
  type ClientEndpointConfig,
  type ClientEndpointRegistry,
} from "../src/types.js";
import { KEY_TYPE_WITNESS_ED25519, KEY_TYPE_WITNESS_FALCON1024 } from "../src/index.js";
import { hexToBytes } from "../src/encoding.js";
import { fakeAddress } from "./fakeSigner.js";
import {
  FakeAlgod,
  alternateSpellings,
  installSigners,
  type FakeHandler,
  type WireKey,
} from "./fakeNetwork.js";
import {
  CosignedUser,
  CosignerEndpoint,
  cosignedKey,
  cosignedPayment,
  group,
  witnessRecord,
} from "./fakeCosigned.js";

const SIGNER = "http://signer.test";
const WITNESS_A = "a1".repeat(32);
const WITNESS_B = "b2".repeat(32);
const WITNESS_C = "c3".repeat(32);
const id = (hex: string, keyType = KEY_TYPE_WITNESS_FALCON1024) => witnessKeyId(keyType, hexToBytes(hex.toLowerCase()));

const originalConnect = discoveryHooks.connect;
const originalTiming = { ...discoveryTiming };
let restore: (() => void) | undefined;
afterEach(() => {
  restore?.();
  restore = undefined;
  discoveryHooks.connect = originalConnect;
  Object.assign(discoveryTiming, originalTiming);
});

type ConnectBehaviour = (signal: AbortSignal) => Promise<SignerClient>;

/**
 * The fake network: the cosigner endpoints by alias, how a connection to
 * each behaves, and every connection made.
 */
class Network {
  endpoints = new Map<string, CosignerEndpoint>();
  behaviour = new Map<string, ConnectBehaviour>();
  connects: string[] = [];
  connectOptions: Array<EndpointCosignerResolverOptions & { signal: AbortSignal }> = [];
  clients = new Map<string, SignerClient[]>();
  closed: string[] = [];
  /** Delay every connection by this many milliseconds. */
  delayMs = 0;
  inFlight = 0;
  maxInFlight = 0;

  add(alias: string, keys: WireKey[]): CosignerEndpoint {
    const endpoint = new CosignerEndpoint(alias, keys);
    this.endpoints.set(alias, endpoint);
    return endpoint;
  }

  /** A client of an endpoint, as a connection makes one, that records its close. */
  client(alias: string): SignerClient {
    const client = new SignerClient(`http://${alias}.test`);
    const close = client.close.bind(client);
    client.close = async () => {
      this.closed.push(alias);
      return close();
    };
    const list = this.clients.get(alias) ?? [];
    list.push(client);
    this.clients.set(alias, list);
    return client;
  }

  install(user?: FakeHandler): void {
    const handlers: Record<string, FakeHandler> = {};
    if (user) handlers[SIGNER] = user;
    for (const [alias, endpoint] of this.endpoints) handlers[`http://${alias}.test`] = endpoint.handle;
    restore = installSigners(handlers);
    discoveryHooks.connect = async (alias, _endpoint, options) => {
      this.connects.push(alias);
      this.connectOptions.push(options);
      this.inFlight++;
      this.maxInFlight = Math.max(this.maxInFlight, this.inFlight);
      try {
        if (this.delayMs > 0) await new Promise((resolve) => setTimeout(resolve, this.delayMs));
        const behaviour = this.behaviour.get(alias);
        if (behaviour) return await behaviour(options.signal);
        return this.client(alias);
      } finally {
        this.inFlight--;
      }
    };
  }
}

function endpointConfig(alias: string, url = `ssh://${alias}.example:1127`): ClientEndpointConfig {
  return { role: "cosigner", url, identityFile: "/nonexistent/.ssh/id_ed25519", knownHostsPath: "/nonexistent/.ssh/known_hosts" };
}

/** A registry with a signer endpoint and cosigner endpoints of these aliases. */
function registry(...aliases: string[]): ClientEndpointRegistry {
  const endpoints: Record<string, ClientEndpointConfig> = {
    primary: { ...endpointConfig("primary"), role: "signer" },
  };
  for (const alias of aliases) endpoints[alias] = endpointConfig(alias);
  return { schemaVersion: 2, endpoints };
}

function target(publicKeyHex: string, keyType = KEY_TYPE_WITNESS_FALCON1024, index = 0): CosignedSignTarget {
  return {
    targetIndex: index,
    cosignedAccount: fakeAddress(21),
    cosignerPublicKeyHex: publicKeyHex,
    cosignerComponentKeyType: keyType,
    cosignerRequiredOn: ["spend"],
  };
}

/** Assert a CosignerDiscoveryError with exactly this message. */
function discoveryError(message: string) {
  return (error: unknown) => {
    assert.ok(error instanceof CosignerDiscoveryError, `error is ${String(error)}`);
    assert.ok(error instanceof SignerError, "a discovery error is an SDK error");
    assert.equal(errorText(error), message, "discovery error text");
    return true;
  };
}

function hostKeyMismatch(alias: string): Error {
  return markSshSetupFailure(
    new SignerUnavailableError(
      `SSH host key mismatch for [${alias}.example]:1127 (possible MITM attack); remove the old key from /nonexistent/.ssh/known_hosts to connect`,
    ),
    "host-key-mismatch",
  );
}

function setupFailure(kind: SshSetupFailure): ConnectBehaviour {
  return async () => {
    throw markSshSetupFailure(new SignerUnavailableError(`setup failed: ${kind}`), kind);
  };
}

describe("Witness Key ID", () => {
  it("matches the shared vectors", () => {
    const zero = new Uint8Array(1793);
    const counting = new Uint8Array(1793).map((_, index) => index % 251);
    assert.equal(
      witnessKeyId("aplane.witness-falcon1024.v1", zero),
      "ROGAFDACF7ASC3EMZRWNKVM73NXHO4P6O4EB7ZXWER37SM63BMFQ",
      "all-zero public key",
    );
    assert.equal(
      witnessKeyId("aplane.witness-falcon1024.v1", counting),
      "HJPRU4QEGLKF7RD6FYHQSG4SFAADHULJYVCVFPSCMIYZLAYW5MNA",
      "counting public key",
    );
    assert.equal(
      witnessKeyId("aplane.witness-ed25519.v1", new Uint8Array(32)),
      "MMN7TOWCUUIJP2VKT5JJW7RC5J6S5LZEHPDNAKEW4G4KYV6XCJJQ",
      "all-zero Ed25519 public key",
    );
    assert.equal(
      witnessKeyId("aplane.witness-ed25519.v1", new Uint8Array(32).map((_, index) => index % 251)),
      "G6RCBPAWGJ7FHBXANDLJ2JYG2THQUKREIUCIRKAVDWEKAOBOJTVQ",
      "counting Ed25519 public key",
    );
  });

  it("is 52 uppercase base32 characters, for any key type and length", () => {
    for (const [keyType, length] of [["x", 0], ["some.other-type.v9", 7], [KEY_TYPE_WITNESS_FALCON1024, 32]] as const) {
      const value = witnessKeyId(keyType, new Uint8Array(length).fill(3));
      assert.match(value, /^[A-Z2-7]{52}$/, `${keyType}/${length}: ${value}`);
    }
  });
});

describe("quoting a value in a discovery message", () => {
  it("quotes as Go's %q does", () => {
    // Each expected text is what Go's fmt.Sprintf("%q", value) gives.
    const cases: Array<[string, string]> = [
      ["", '""'],
      ["a1b", '"a1b"'],
      ['a"b\\c', '"a\\"b\\\\c"'],
      [
        "a\"b\\c\x00\x07\x08\t\n\x0b\x0c\r\x1b\x1f\x7f \u00e9 \u0080\u0085\u009f z",
        '"a\\"b\\\\c\\x00\\a\\b\\t\\n\\v\\f\\r\\x1b\\x1f\\x7f \u00e9 \\u0080\\u0085\\u009f z"',
      ],
    ];
    for (const [value, want] of cases) {
      assert.equal(quoteLikeGo(value), want, `quoting ${JSON.stringify(value)}`);
    }
  });

  it("quotes a bad cosigner public key in the refusal", async () => {
    const resolver = new EndpointCosignerResolver(registry("alpha"));
    await assert.rejects(
      resolver.resolve(target("a1\t\x7f\"")),
      discoveryError('cosigner discovery: the account\'s cosigner public key "a1\\t\\x7f\\"" is not valid hex'),
    );
    await resolver.close();
  });

  it("quotes endpoint aliases in the messages that name them", async () => {
    const net = new Network();
    const odd = 'al"ph\\a\t1';
    // The alias cannot be a host name: its endpoint has a plain URL, and its
    // connection reaches a stand-in that lists the key.
    net.add("odd-host", [witnessRecord(WITNESS_A)]);
    net.behaviour.set(odd, async () => net.client("odd-host"));
    net.add("beta", [witnessRecord(WITNESS_A)]);
    net.install();
    const reg = registry("beta");
    reg.endpoints[odd] = endpointConfig(odd, "ssh://odd.example:1127");
    const resolver = new EndpointCosignerResolver(reg);
    await assert.rejects(
      resolver.resolve(target(WITNESS_A)),
      discoveryError(
        `cosigner discovery: Witness Key ID ${id(WITNESS_A)} (${KEY_TYPE_WITNESS_FALCON1024}) is listed by endpoints ` +
          '"al\\"ph\\\\a\\t1", "beta"; each witness key needs exactly one endpoint',
      ),
    );
    await assert.rejects(
      resolver.resolve(target(WITNESS_C)),
      discoveryError(
        `cosigner discovery: no endpoint lists Witness Key ID ${id(WITNESS_C)} (${KEY_TYPE_WITNESS_FALCON1024}); ` +
          'endpoints: "al\\"ph\\\\a\\t1" ok, "beta" ok',
      ),
    );
    await resolver.close();
  });
});

describe("EndpointCosignerResolver", () => {
  it("routes a key to the one endpoint that lists it, under its Witness Key ID", async () => {
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A)]);
    net.add("beta", [witnessRecord(WITNESS_B)]);
    net.install();
    const resolver = new EndpointCosignerResolver(registry("beta", "alpha"));
    const resolved = await resolver.resolve(target(WITNESS_B));
    assert.equal(resolved.client, net.clients.get("beta")?.[0], "routed to another endpoint's client");
    assert.equal(resolved.componentKey, id(WITNESS_B), "component key is not the Witness Key ID");
    assert.deepEqual([...net.connects].sort(), ["alpha", "beta"], "not every cosigner endpoint was probed");
    await resolver.close();
  });

  it("compares public keys without regard to case", async () => {
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A.toUpperCase())]);
    net.install();
    const resolver = new EndpointCosignerResolver(registry("alpha"));
    const resolved = await resolver.resolve(target(WITNESS_A));
    assert.equal(resolved.componentKey, id(WITNESS_A), "component key");
    const again = await resolver.resolve(target(WITNESS_A.toUpperCase()));
    assert.equal(again.client, resolved.client, "an uppercase required key did not match");
    await resolver.close();
  });

  it("refuses a key that more than one endpoint lists", async () => {
    const net = new Network();
    net.add("zulu", [witnessRecord(WITNESS_A)]);
    net.add("alpha", [witnessRecord(WITNESS_A)]);
    net.add("mike", [witnessRecord(WITNESS_B)]);
    net.install();
    const resolver = new EndpointCosignerResolver(registry("zulu", "mike", "alpha"));
    await assert.rejects(
      resolver.resolve(target(WITNESS_A)),
      discoveryError(
        `cosigner discovery: Witness Key ID ${id(WITNESS_A)} (${KEY_TYPE_WITNESS_FALCON1024}) is listed by endpoints ` +
          '"alpha", "zulu"; each witness key needs exactly one endpoint',
      ),
    );
    await resolver.close();
  });

  it("refuses a key no endpoint lists, naming every endpoint's state", async () => {
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A)]);
    net.add("beta", []);
    net.behaviour.set("beta", async () => {
      throw new SignerUnavailableError("Failed to connect: ECONNREFUSED");
    });
    net.install();
    const resolver = new EndpointCosignerResolver(registry("beta", "alpha"));
    await assert.rejects(
      resolver.resolve(target(WITNESS_C)),
      discoveryError(
        `cosigner discovery: no endpoint lists Witness Key ID ${id(WITNESS_C)} (${KEY_TYPE_WITNESS_FALCON1024}); ` +
          'endpoints: "alpha" ok, "beta" unreachable',
      ),
    );
    await resolver.close();
  });

  it("refuses when endpoints.yaml lists no cosigner endpoint", async () => {
    const net = new Network();
    net.install();
    const resolver = new EndpointCosignerResolver(registry());
    await assert.rejects(
      resolver.resolve(target(WITNESS_A)),
      discoveryError("cosigner discovery: endpoints.yaml lists no cosigner endpoint"),
    );
    assert.deepEqual(net.connects, [], "an endpoint was connected");
  });

  it("does not report an endpoint that failed but was not needed", async () => {
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A)]);
    net.add("beta", []).keysReply = () => ({ status: 403, body: { error: "signer is locked", code: "locked" } });
    net.install();
    const resolver = new EndpointCosignerResolver(registry("alpha", "beta"));
    const resolved = await resolver.resolve(target(WITNESS_A));
    assert.equal(resolved.componentKey, id(WITNESS_A), "a failed endpoint that was not needed failed the resolve");
    await resolver.close();
  });

  it("aborts the whole discovery on a host key mismatch at any endpoint, needed or not", async () => {
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A)]);
    net.add("beta", [witnessRecord(WITNESS_B)]);
    const mismatch = hostKeyMismatch("beta");
    // The mismatch shows once alpha has been read.
    net.behaviour.set("beta", async () => {
      await new Promise((resolve) => setTimeout(resolve, 30));
      throw mismatch;
    });
    net.install();
    const resolver = new EndpointCosignerResolver(registry("alpha", "beta"));
    await assert.rejects(resolver.resolve(target(WITNESS_A)), (error: unknown) => {
      discoveryError(`cosigner discovery: endpoint "beta": ${mismatch.message}`)(error);
      assert.equal((error as CosignerDiscoveryError).cause, mismatch, "the cause is not the mismatch");
      return true;
    });
    // Nothing found is kept: alpha's connection is closed too.
    assert.ok(net.closed.includes("alpha"), `connections still open: closed ${net.closed.join(", ")}`);
    await resolver.close();
  });

  it("maps each failure to the endpoint's state", async () => {
    const net = new Network();
    const failures: Array<[string, (endpoint: CosignerEndpoint) => void, string]> = [
      ["a-ok", () => undefined, "ok"],
      ["b-refused", () => net.behaviour.set("b-refused", async () => {
        throw new SignerUnavailableError("Failed to connect: ECONNREFUSED");
      }), "unreachable"],
      ["c-unenrolled", () => net.behaviour.set("c-unenrolled", async () => {
        throw new AuthenticationError("SSH connection failed: the client's SSH key is not enrolled at the signer");
      }), "authentication failed"],
      ["d-unknown-host", () => net.behaviour.set("d-unknown-host", setupFailure("unknown-host-key")), "configuration invalid"],
      ["e-identity", () => net.behaviour.set("e-identity", setupFailure("identity")), "configuration invalid"],
      ["f-known-hosts", () => net.behaviour.set("f-known-hosts", setupFailure("known-hosts")), "configuration invalid"],
      ["g-401", (endpoint) => {
        endpoint.keysReply = () => ({ status: 401, body: { error: "no authenticated principal", code: "unauthorized" } });
      }, "authentication failed"],
      ["h-403", (endpoint) => {
        endpoint.keysReply = () => ({ status: 403, body: { error: "forbidden", code: "forbidden" } });
      }, "authentication failed"],
      ["i-locked", (endpoint) => {
        endpoint.keysReply = () => ({ status: 403, body: { error: "signer is locked", code: "locked" } });
      }, "locked"],
      ["j-503", (endpoint) => {
        endpoint.keysReply = () => ({ status: 503, body: { error: "product runtime unavailable", code: "unavailable" } });
      }, "unreachable"],
      ["k-404", (endpoint) => {
        endpoint.keysReply = () => ({ status: 404, body: { error: "not found", code: "not_found" } });
      }, "configuration invalid"],
      ["l-unreadable", (endpoint) => {
        endpoint.keysReply = () => ({ raw: '{"keys": [' });
      }, "invalid cosigner metadata"],
    ];
    for (const [alias, set] of failures) set(net.add(alias, [witnessRecord(WITNESS_B)]));
    net.install();
    const resolver = new EndpointCosignerResolver(registry(...failures.map(([alias]) => alias).reverse()));
    const states = failures.map(([alias, , state]) => `"${alias}" ${state}`).join(", ");
    await assert.rejects(
      resolver.resolve(target(WITNESS_A)),
      discoveryError(
        `cosigner discovery: no endpoint lists Witness Key ID ${id(WITNESS_A)} (${KEY_TYPE_WITNESS_FALCON1024}); endpoints: ${states}`,
      ),
    );
    // A connection to an endpoint that failed is not kept.
    for (const [alias, , state] of failures) {
      if (state === "ok" || !net.clients.has(alias)) continue;
      assert.ok(net.closed.includes(alias), `${alias}'s connection was kept`);
    }
    await resolver.close();
  });

  it("reads a refusal's status before its code: a 401 is never locked", async () => {
    const net = new Network();
    const failures: Array<[string, (endpoint: CosignerEndpoint) => void, string]> = [
      ["a-401-locked", (endpoint) => {
        endpoint.keysReply = () => ({ status: 401, body: { error: "signer is locked", code: "locked" } });
      }, "authentication failed"],
      ["b-403-locked", (endpoint) => {
        endpoint.keysReply = () => ({ status: 403, body: { error: "signer is locked", code: "locked" } });
      }, "locked"],
      ["c-503-locked", (endpoint) => {
        endpoint.keysReply = () => ({ status: 503, body: { error: "signer is locked", code: "locked" } });
      }, "locked"],
    ];
    for (const [alias, set] of failures) set(net.add(alias, [witnessRecord(WITNESS_B)]));
    net.install();
    const resolver = new EndpointCosignerResolver(registry(...failures.map(([alias]) => alias)));
    const states = failures.map(([alias, , state]) => `"${alias}" ${state}`).join(", ");
    await assert.rejects(
      resolver.resolve(target(WITNESS_A)),
      discoveryError(
        `cosigner discovery: no endpoint lists Witness Key ID ${id(WITNESS_A)} (${KEY_TYPE_WITNESS_FALCON1024}); endpoints: ${states}`,
      ),
    );
    await resolver.close();
  });

  it("reads a /keys body that breaks as a transport failure, apart from one that does not decode", async () => {
    const net = new Network();
    const failures: Array<[string, (endpoint: CosignerEndpoint) => void, string]> = [
      // A body that does not arrive whole is not an unreadable answer.
      ["b-cut-off", (endpoint) => {
        endpoint.keysReply = () => ({ brokenAfter: '{"keys": [' });
      }, "unreachable"],
      ["c-unreadable", (endpoint) => {
        endpoint.keysReply = () => ({ raw: '{"keys": [' });
      }, "invalid cosigner metadata"],
    ];
    for (const [alias, set] of failures) set(net.add(alias, [witnessRecord(WITNESS_B)]));
    net.install();
    const resolver = new EndpointCosignerResolver(registry(...failures.map(([alias]) => alias)));
    const states = failures.map(([alias, , state]) => `"${alias}" ${state}`).join(", ");
    await assert.rejects(
      resolver.resolve(target(WITNESS_A)),
      discoveryError(
        `cosigner discovery: no endpoint lists Witness Key ID ${id(WITNESS_A)} (${KEY_TYPE_WITNESS_FALCON1024}); endpoints: ${states}`,
      ),
    );
    await resolver.close();
  });

  it("maps the other failures to the endpoint's state", async () => {
    discoveryTiming.endpointMs = 40;
    const net = new Network();
    const misspelled = alternateSpellings(fakeAddress(9))[0];
    const failures: Array<[string, (endpoint: CosignerEndpoint) => void, string]> = [
      ["a-locked-503", (endpoint) => {
        endpoint.keysReply = () => ({ status: 503, body: { error: "signer is locked", code: "locked" } });
      }, "locked"],
      ["b-dropped", (endpoint) => {
        endpoint.keysReply = () => "drop";
      }, "unreachable"],
      ["c-hangs", () => net.behaviour.set("c-hangs", () => new Promise<SignerClient>(() => undefined)), "unreachable"],
      ["c2-body-stalls", (endpoint) => {
        endpoint.keysReply = () => ({ stallsAfter: '{"keys": [' });
      }, "unreachable"],
      ["d-bad-hex", (endpoint) => {
        endpoint.keys.push({ ...witnessRecord(WITNESS_C), public_key_hex: "a1b" });
      }, "invalid cosigner metadata"],
      ["e-wrong-id", (endpoint) => {
        endpoint.keys.push({ ...witnessRecord(WITNESS_C), address: id(WITNESS_A) });
      }, "invalid cosigner metadata"],
      ["f-misspelled", (endpoint) => {
        endpoint.keys.push({ address: misspelled, key_type: "native.ed25519" });
      }, "invalid cosigner metadata"],
      ["g-not-hex", (endpoint) => {
        endpoint.keys.push({ ...witnessRecord(WITNESS_C), public_key_hex: "zz" });
      }, "invalid cosigner metadata"],
      ["h-teapot", (endpoint) => {
        endpoint.keysReply = () => ({ status: 418, body: { error: "teapot" } });
      }, "configuration invalid"],
      ["h-unkeyed", (endpoint) => {
        // Its address is the Witness Key ID of an empty key, so only the
        // empty public key is wrong.
        endpoint.keys.push(witnessRecord(""));
      }, "invalid cosigner metadata"],
    ];
    for (const [alias, set] of failures) set(net.add(alias, [witnessRecord(WITNESS_B)]));
    net.install();
    const reg = registry(...failures.map(([alias]) => alias));
    reg.endpoints["i-bad-url"] = endpointConfig("i-bad-url", "http://i-bad-url.example");
    const resolver = new EndpointCosignerResolver(reg);
    const states = [...failures.map(([alias, , state]) => `"${alias}" ${state}`), '"i-bad-url" configuration invalid'].join(", ");
    await assert.rejects(
      resolver.resolve(target(WITNESS_A)),
      discoveryError(
        `cosigner discovery: no endpoint lists Witness Key ID ${id(WITNESS_A)} (${KEY_TYPE_WITNESS_FALCON1024}); endpoints: ${states}`,
      ),
    );
    assert.ok(!net.connects.includes("i-bad-url"), "an endpoint with a bad URL was connected");
    await resolver.close();
  });

  it("skips records that are not witness keys, or name no key type", async () => {
    const net = new Network();
    net.add("alpha", [
      { address: fakeAddress(3), key_type: "native.ed25519", public_key_hex: "not hex" },
      { address: "NOT-AN-ID", key_type: "", public_key_hex: "zz", is_witness_key: true },
      witnessRecord(WITNESS_A),
    ]);
    net.install();
    const resolver = new EndpointCosignerResolver(registry("alpha"));
    const resolved = await resolver.resolve(target(WITNESS_A));
    assert.equal(resolved.componentKey, id(WITNESS_A), "component key");
    await resolver.close();
  });

  it("matches the key type as well as the public key", async () => {
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A, "aplane.witness-other.v1")]);
    net.add("beta", [witnessRecord(WITNESS_A)]);
    net.install();
    const resolver = new EndpointCosignerResolver(registry("alpha", "beta"));
    const resolved = await resolver.resolve(target(WITNESS_A));
    assert.equal(resolved.client, net.clients.get("beta")?.[0], "matched a record of another key type");
    const other = await resolver.resolve(target(WITNESS_A, "aplane.witness-other.v1"));
    assert.equal(other.client, net.clients.get("alpha")?.[0], "the other key type");
    assert.equal(other.componentKey, id(WITNESS_A, "aplane.witness-other.v1"), "other key type's ID");
    await resolver.close();
  });

  it("probes at most four endpoints at once", async () => {
    const net = new Network();
    const aliases = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
    for (const alias of aliases) net.add(alias, []);
    net.add("j", [witnessRecord(WITNESS_A)]);
    net.delayMs = 15;
    net.install();
    const resolver = new EndpointCosignerResolver(registry(...aliases, "j"));
    await resolver.resolve(target(WITNESS_A));
    assert.equal(net.maxInFlight, 4, `${net.maxInFlight} endpoints were probed at once`);
    assert.equal(net.connects.length, 10, "not every endpoint was probed");
    await resolver.close();
  });

  it("gives an endpoint that does not answer up after its own limit, and closes its late connection", async () => {
    discoveryTiming.endpointMs = 30;
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A)]);
    net.add("slow", [witnessRecord(WITNESS_B)]);
    // A connection that ignores the signal and arrives late.
    net.behaviour.set("slow", () => new Promise((resolve) => setTimeout(() => resolve(net.client("slow")), 120)));
    net.install();
    const resolver = new EndpointCosignerResolver(registry("alpha", "slow"));
    const started = Date.now();
    await assert.rejects(
      resolver.resolve(target(WITNESS_B)),
      discoveryError(
        `cosigner discovery: no endpoint lists Witness Key ID ${id(WITNESS_B)} (${KEY_TYPE_WITNESS_FALCON1024}); ` +
          'endpoints: "alpha" ok, "slow" unreachable',
      ),
    );
    assert.ok(Date.now() - started < 110, `the resolve waited ${Date.now() - started} ms for a slow endpoint`);
    await new Promise((resolve) => setTimeout(resolve, 200));
    assert.ok(net.closed.includes("slow"), "the late connection was left open");
    await resolver.close();
  });

  it("ends the sweep at its time limit, and an endpoint not yet probed is unreachable", async () => {
    discoveryTiming.endpointMs = 5_000;
    discoveryTiming.sweepMs = 60;
    const net = new Network();
    const aliases = ["a", "b", "c", "d", "e", "f"];
    for (const alias of aliases) {
      net.add(alias, []);
      net.behaviour.set(alias, (signal) => new Promise((_, reject) => {
        signal.addEventListener("abort", () => reject(new SignerUnavailableError("SSH setup canceled")), { once: true });
      }));
    }
    net.install();
    const resolver = new EndpointCosignerResolver(registry(...aliases));
    const started = Date.now();
    await assert.rejects(
      resolver.resolve(target(WITNESS_A)),
      discoveryError(
        `cosigner discovery: no endpoint lists Witness Key ID ${id(WITNESS_A)} (${KEY_TYPE_WITNESS_FALCON1024}); ` +
          `endpoints: ${aliases.map((alias) => `"${alias}" unreachable`).join(", ")}`,
      ),
    );
    assert.ok(Date.now() - started < 1_000, `the sweep took ${Date.now() - started} ms`);
    assert.equal(net.connects.length, 4, `${net.connects.length} endpoints were probed; the rest should not be`);
    await resolver.close();
  });

  it("refuses a target that names no valid cosigner key, before connecting", async () => {
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A)]);
    net.install();
    const resolver = new EndpointCosignerResolver(registry("alpha"));
    await assert.rejects(
      resolver.resolve(target("")),
      discoveryError('cosigner discovery: the account\'s cosigner public key "" is not valid hex'),
    );
    await assert.rejects(
      resolver.resolve(target("xyz")),
      discoveryError('cosigner discovery: the account\'s cosigner public key "xyz" is not valid hex'),
    );
    // The public key is checked first.
    await assert.rejects(
      resolver.resolve(target("a1b", "")),
      discoveryError('cosigner discovery: the account\'s cosigner public key "a1b" is not valid hex'),
    );
    await assert.rejects(
      resolver.resolve(target(WITNESS_A, "")),
      discoveryError("cosigner discovery: the account names no cosigner key type"),
    );
    assert.deepEqual(net.connects, [], "an endpoint was connected for an invalid target");
    // A closed resolver still checks the key first.
    await resolver.close();
    await assert.rejects(resolver.resolve(target("")), discoveryError('cosigner discovery: the account\'s cosigner public key "" is not valid hex'));
    await assert.rejects(resolver.resolve(target(WITNESS_A)), discoveryError("cosigner discovery: the resolver is closed"));
  });

  it("refuses a registry with more cosigner endpoints than the limit when it resolves", async () => {
    const net = new Network();
    net.install();
    const aliases = Array.from({ length: 13 }, (_, index) => `c${index}`);
    const resolver = new EndpointCosignerResolver(registry(...aliases));
    await assert.rejects(
      resolver.resolve(target(WITNESS_A)),
      discoveryError("cosigner discovery: endpoints.yaml lists 13 cosigner endpoints; the limit is 12"),
    );
    assert.deepEqual(net.connects, [], "an endpoint was connected");
  });

  it("counts a key one endpoint lists twice as one listing", async () => {
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A), witnessRecord(WITNESS_A.toUpperCase())]);
    net.install();
    const resolver = new EndpointCosignerResolver(registry("alpha"));
    const resolved = await resolver.resolve(target(WITNESS_A));
    assert.equal(resolved.componentKey, id(WITNESS_A), "a key listed twice by one endpoint was refused");
    await resolver.close();
  });

  it("reports the first host key mismatch in alias order, and keeps nothing from that sweep", async () => {
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A)]);
    net.add("mike", []);
    net.add("zulu", []);
    const mike = hostKeyMismatch("mike");
    const zulu = hostKeyMismatch("zulu");
    // Both mismatches show at once; mike's is reported, being first by alias.
    net.behaviour.set("zulu", async () => {
      throw zulu;
    });
    net.behaviour.set("mike", async () => {
      throw mike;
    });
    net.install();
    const resolver = new EndpointCosignerResolver(registry("zulu", "mike", "alpha"));
    await assert.rejects(resolver.resolve(target(WITNESS_A)), discoveryError(`cosigner discovery: endpoint "mike": ${mike.message}`));
    // Nothing was kept: the next call sweeps again.
    net.behaviour.delete("mike");
    net.behaviour.delete("zulu");
    const resolved = await resolver.resolve(target(WITNESS_A));
    assert.equal(resolved.componentKey, id(WITNESS_A), "the sweep after a mismatch did not route the key");
    assert.equal(net.connects.filter((alias) => alias === "alpha").length, 2, `alpha connects: ${net.connects.join(", ")}`);
    await resolver.close();
  });

  it("connects with the options it was given", async () => {
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A)]);
    net.install();
    const resolver = new EndpointCosignerResolver(registry("alpha"), {
      trustOnFirstUse: true,
      sshSetupTimeout: 1234,
      timeout: 5678,
    });
    await resolver.resolve(target(WITNESS_A));
    const options = net.connectOptions[0];
    assert.equal(options.trustOnFirstUse, true, "trustOnFirstUse");
    assert.equal(options.sshSetupTimeout, 1234, "sshSetupTimeout");
    assert.equal(options.timeout, 5678, "timeout");
    await resolver.close();
  });
});

describe("EndpointCosignerResolver's cache", () => {
  it("keeps the sweep, and sweeps once more for each miss", async () => {
    const net = new Network();
    const alpha = net.add("alpha", [witnessRecord(WITNESS_A)]);
    const beta = net.add("beta", [witnessRecord(WITNESS_B)]);
    net.install();
    const resolver = new EndpointCosignerResolver(registry("alpha", "beta"));
    const reads = () => [alpha.count("/keys"), beta.count("/keys")];

    await resolver.resolve(target(WITNESS_A));
    await resolver.resolve(target(WITNESS_B));
    await resolver.resolve(target(WITNESS_A));
    assert.deepEqual(reads(), [1, 1], "a key the kept sweep routes was swept for again");

    // A miss sweeps once more, and only once.
    await assert.rejects(resolver.resolve(target(WITNESS_C)), CosignerDiscoveryError);
    assert.deepEqual(reads(), [2, 2], "a miss did not sweep exactly once");
    await assert.rejects(resolver.resolve(target(WITNESS_C)), CosignerDiscoveryError);
    assert.deepEqual(reads(), [3, 3], "a second miss did not sweep exactly once");

    // The fresh sweep finds a key listed since.
    beta.keys.push(witnessRecord(WITNESS_C));
    const resolved = await resolver.resolve(target(WITNESS_C));
    assert.equal(resolved.client, net.clients.get("beta")?.[0], "the key listed since was not found");
    assert.deepEqual(reads(), [4, 4], "finding a new key did not sweep exactly once");
    // The connections were kept across the sweeps.
    assert.deepEqual([...net.connects].sort(), ["alpha", "beta"], "a fresh sweep reconnected");
    await resolver.close();
  });

  it("reads kept connections again on a fresh sweep, reconnects failed endpoints, and closes what it drops", async () => {
    const net = new Network();
    const alpha = net.add("alpha", [witnessRecord(WITNESS_A)]);
    const beta = net.add("beta", [witnessRecord(WITNESS_B)]);
    beta.keysReply = () => ({ status: 403, body: { error: "signer is locked", code: "locked" } });
    net.install();
    const resolver = new EndpointCosignerResolver(registry("alpha", "beta"));
    await resolver.resolve(target(WITNESS_A));
    assert.deepEqual(net.closed, ["beta"], "a locked endpoint's connection was kept");

    // beta unlocks; alpha's kept connection now fails its read.
    beta.keysReply = undefined;
    let alphaReads = 0;
    alpha.keysReply = () => (++alphaReads === 1
      ? { status: 403, body: { error: "signer is locked", code: "locked" } }
      : { body: { keys: alpha.keys } });
    const resolved = await resolver.resolve(target(WITNESS_B));
    assert.equal(resolved.client, net.clients.get("beta")?.[1], "beta was not connected afresh");
    assert.deepEqual([...net.connects].sort(), ["alpha", "alpha", "beta", "beta"], `connects: ${net.connects.join(", ")}`);
    assert.equal(net.closed.filter((alias) => alias === "alpha").length, 1, `alpha's failed connection was not closed: ${net.closed.join(", ")}`);
    const again = await resolver.resolve(target(WITNESS_A));
    assert.equal(again.client, net.clients.get("alpha")?.[1], "alpha's new connection was not kept");
    await resolver.close();
  });

  it("keeps nothing from a fresh sweep the caller's signal ended, and closes the kept connections", async () => {
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A)]);
    const beta = net.add("beta", []);
    net.install();
    const resolver = new EndpointCosignerResolver(registry("alpha", "beta"));
    await resolver.resolve(target(WITNESS_A));
    const controller = new AbortController();
    beta.keysReply = () => {
      controller.abort();
      return { body: { keys: [] } };
    };
    await assert.rejects(
      resolver.resolve(target(WITNESS_C), { signal: controller.signal }),
      discoveryError("cosigner discovery: Request aborted by caller"),
    );
    assert.ok(net.closed.includes("alpha"), `alpha's kept connection was left open: closed ${net.closed.join(", ")}`);
    beta.keysReply = undefined;
    const resolved = await resolver.resolve(target(WITNESS_A));
    assert.equal(resolved.client, net.clients.get("alpha")?.[1], "the next resolve answered from the ended sweep");
    await resolver.close();
  });

  it("replaces a connection that went down", async () => {
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A)]);
    net.install();
    const resolver = new EndpointCosignerResolver(registry("alpha"));
    const first = await resolver.resolve(target(WITNESS_A));
    await first.client.close();
    const second = await resolver.resolve(target(WITNESS_A));
    assert.notEqual(second.client, first.client, "a closed connection was handed out again");
    assert.deepEqual(net.connects, ["alpha", "alpha"], "the endpoint was not connected again");
    await resolver.close();
  });

  it("closes every connection it opened, and resolves nothing after", async () => {
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A)]);
    net.add("beta", [witnessRecord(WITNESS_B)]);
    net.install();
    const resolver = new EndpointCosignerResolver(registry("alpha", "beta"));
    await resolver.resolve(target(WITNESS_A));
    await resolver.close();
    assert.deepEqual([...net.closed].sort(), ["alpha", "beta"], "a connection was left open");
    await assert.rejects(resolver.resolve(target(WITNESS_A)), discoveryError("cosigner discovery: the resolver is closed"));
  });

  it("stops a sweep when the caller's signal aborts, and keeps nothing from it", async () => {
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A)]);
    const controller = new AbortController();
    let hang = true;
    net.behaviour.set("alpha", (signal) => {
      if (!hang) return Promise.resolve(net.client("alpha"));
      controller.abort();
      return new Promise((_, reject) => {
        signal.addEventListener("abort", () => reject(new SignerUnavailableError("SSH setup canceled")), { once: true });
      });
    });
    net.install();
    const resolver = new EndpointCosignerResolver(registry("alpha"));
    await assert.rejects(
      resolver.resolve(target(WITNESS_A), { signal: controller.signal }),
      discoveryError("cosigner discovery: Request aborted by caller"),
    );
    hang = false;
    const resolved = await resolver.resolve(target(WITNESS_A));
    assert.equal(resolved.componentKey, id(WITNESS_A), "the next resolve did not sweep again");
    await resolver.close();
  });
});

/** A function resolver that records the targets it is asked for, and the user requests made before. */
function recordingResolver(user: CosignedUser, answer: (target: CosignedSignTarget) => Promise<any>) {
  const calls: Array<{ index: number; before: string[] }> = [];
  const resolver: CosignedCosignerResolver = async (item) => {
    calls.push({ index: item.targetIndex, before: [...user.paths] });
    return answer(item);
  };
  return { resolver, calls };
}

describe("the cosigned sequence's cosigner resolution", () => {
  const account = fakeAddress(21);

  for (const [name, setup] of [
    ["discovery that finds no endpoint", (net: Network) => {
      net.add("alpha", [witnessRecord(WITNESS_B)]);
      return { cosignerResolver: new EndpointCosignerResolver(registry("alpha")) };
    }],
    ["a resolver that throws", () => ({
      cosignerResolver: async () => {
        throw new RangeError("no cosigner for this account");
      },
    })],
    ["nothing configured", () => ({})],
  ] as Array<[string, (net: Network) => Record<string, unknown>]>) {
    it(`${name} fails a spend before any approval-bearing request`, async () => {
      const net = new Network();
      const options = setup(net);
      const user = new CosignedUser([cosignedKey(account, WITNESS_A)]);
      net.install(user.handle);
      const node = new FakeAlgod();
      const client = new SignerClient(SIGNER);
      await assert.rejects(client.sendPrepared(node as any, group(cosignedPayment(account)), options), (error: unknown) => {
        assert.ok(!(error instanceof SignOutcomeUnknownError), `error is an unknown outcome: ${String(error)}`);
        return true;
      });
      assert.deepEqual(user.approvalRequests(), [], `approval-bearing requests were made: ${user.paths.join(", ")}`);
      assert.ok(!user.paths.includes("/plan"), `the group was planned: ${user.paths.join(", ")}`);
      for (const endpoint of net.endpoints.values()) {
        assert.equal(endpoint.count("/sign/component"), 0, "the cosigner was asked to sign");
      }
      assert.equal(node.submitted.length, 0, "something was submitted");
    });
  }

  it("refuses a resolver that returns no client, naming the position", async () => {
    const net = new Network();
    const first = fakeAddress(25);
    const second = fakeAddress(26);
    const user = new CosignedUser([cosignedKey(first, WITNESS_A), cosignedKey(second, WITNESS_B)]);
    net.install(user.handle);
    const cosignerClient = new SignerClient("http://alpha.test");
    await assert.rejects(
      new SignerClient(SIGNER).sendPrepared(new FakeAlgod() as any, group(cosignedPayment(first), cosignedPayment(second)), {
        cosignerResolver: async (item) => (item.targetIndex === 1 ? ({} as any) : { client: cosignerClient }),
      }),
      (error: unknown) => {
        assert.ok(error instanceof SignerError && !(error instanceof SignOutcomeUnknownError), `error is ${String(error)}`);
        assert.equal(errorText(error), "cosigner resolver returned no client for prepared transaction 1", "error text");
        return true;
      },
    );
    assert.deepEqual(user.approvalRequests(), [], `approval-bearing requests were made: ${user.paths.join(", ")}`);
  });

  it("sends the cosigner requests in the order of their first target position", async () => {
    const net = new Network();
    const accounts = [fakeAddress(25), fakeAddress(26), fakeAddress(27)];
    // Position 0 and 2 need beta's key, position 1 alpha's: beta is asked first.
    const alpha = net.add("alpha", [witnessRecord(WITNESS_A)]);
    const beta = net.add("beta", [witnessRecord(WITNESS_B)]);
    const user = new CosignedUser([
      cosignedKey(accounts[0], WITNESS_B),
      cosignedKey(accounts[1], WITNESS_A),
      cosignedKey(accounts[2], WITNESS_B),
    ]);
    const asked: string[] = [];
    const record = (endpoint: CosignerEndpoint) => {
      const handle = endpoint.handle;
      endpoint.handle = (path, body) => {
        if (path === "/sign/component") asked.push(endpoint.alias);
        return handle(path, body);
      };
    };
    record(alpha);
    record(beta);
    net.install(user.handle);
    const resolver = new EndpointCosignerResolver(registry("alpha", "beta"));
    await new SignerClient(SIGNER).sendPrepared(new FakeAlgod() as any, group(...accounts.map((account) => cosignedPayment(account))), {
      cosignerResolver: resolver,
    });
    assert.deepEqual(asked, ["beta", "alpha"], `cosigner request order: ${asked.join(", ")}`);
    assert.deepEqual(beta.componentRequests[0].targets.map((item: any) => item.target_index), [0, 2], "beta's targets");
    await resolver.close();
  });

  it("sends one cosigner request per witness key, whatever the resolver returns for each target", async () => {
    const net = new Network();
    const alpha = net.add("alpha", [witnessRecord(WITNESS_A), witnessRecord(WITNESS_B)]);
    const other = fakeAddress(28);
    const user = new CosignedUser([cosignedKey(account, WITNESS_A), cosignedKey(other, WITNESS_B.toUpperCase())]);
    net.install(user.handle);
    // The cosigner node refuses a request that leaves out an account's first
    // transaction in the group, so an account's targets travel together even
    // when the resolver returns a new client, and one component key, each time.
    await new SignerClient(SIGNER).sendPrepared(
      new FakeAlgod() as any,
      group(cosignedPayment(account), cosignedPayment(other), cosignedPayment(account), cosignedPayment(other)),
      { cosignerResolver: async () => ({ client: new SignerClient("http://alpha.test"), componentKey: id(WITNESS_A) }) },
    );
    assert.deepEqual(
      alpha.componentRequests.map((request: any) => request.targets.map((item: any) => item.target_index)),
      [[0, 2], [1, 3]],
      "the cosigner requests' targets",
    );
  });

  it("passes a resolver's own error on as it is", async () => {
    const net = new Network();
    const user = new CosignedUser([cosignedKey(account, WITNESS_A)]);
    net.install(user.handle);
    const own = new RangeError("no cosigner for this account");
    await assert.rejects(
      new SignerClient(SIGNER).sendPrepared(new FakeAlgod() as any, group(cosignedPayment(account)), {
        cosignerResolver: async () => {
          throw own;
        },
      }),
      (error: unknown) => {
        assert.equal(error, own, `error is ${String(error)}`);
        return true;
      },
    );
  });

  // A resolver that throws what a lost answer elsewhere left it: an Error
  // whose cause carries the mark, or the marked error itself.
  const lostElsewhere = () => markLostAnswer(new SignerError("Server returned invalid JSON"), "sdk-elsewhere");
  for (const [when, mayTakeListedPath] of [["up front", false], ["late", true]] as Array<[string, boolean]>) {
    for (const [what, thrown] of [
      ["an Error whose cause is a lost answer", () => new Error("cosigner lookup failed", { cause: lostElsewhere() })],
      ["a lost answer itself", lostElsewhere],
    ] as Array<[string, () => Error]>) {
      it(`a resolver that throws ${what}, ${when}, is a plain error passed on as it is`, async () => {
        const net = new Network();
        const user = new CosignedUser([cosignedKey(account, WITNESS_A, mayTakeListedPath)]);
        user.pathFor = () => "spending_rekey";
        net.install(user.handle);
        const own = thrown();
        const keysBefore = Object.keys(own);
        const { resolver, calls } = recordingResolver(user, async () => {
          throw own;
        });
        const node = new FakeAlgod();
        await assert.rejects(
          new SignerClient(SIGNER).sendPrepared(
            node as any,
            group(cosignedPayment(account, mayTakeListedPath ? fakeAddress(23) : undefined)),
            { cosignerResolver: resolver },
          ),
          (error: unknown) => {
            assert.ok(!(error instanceof SignOutcomeUnknownError), `error is an unknown outcome: ${String(error)}`);
            assert.equal(error, own, `error is not the resolver's own: ${String(error)}`);
            assert.equal(errorText(error), errorText(own), "the resolver's error text changed");
            assert.deepEqual(Object.keys(own), keysBefore, "the resolver's error gained an enumerable property");
            return true;
          },
        );
        assert.equal(calls.length, 1, `resolver calls ${calls.length}`);
        assert.equal(
          calls[0].before.includes("/sign/component"),
          mayTakeListedPath,
          `resolved ${mayTakeListedPath ? "before" : "after"} the base component: ${calls[0].before.join(", ")}`,
        );
        assert.ok(!user.paths.includes("/sign/assemble"), `the group was assembled: ${user.paths.join(", ")}`);
        assert.equal(node.submitted.length, 0, "something was submitted");
      });
    }
  }

  it("a listed rekey needs no cosigner, configured or not", async () => {
    const net = new Network();
    const user = new CosignedUser([cosignedKey(account, WITNESS_A, true)]);
    user.pathFor = () => "listed_rekey";
    net.install(user.handle);
    const node = new FakeAlgod();
    const client = new SignerClient(SIGNER);
    const result = await client.sendPrepared(node as any, group(cosignedPayment(account, fakeAddress(23))));
    assert.equal(result.outcome, "confirmed", "the listed rekey was not sent");
    const { resolver, calls } = recordingResolver(user, async () => {
      throw new Error("the resolver was asked about a listed rekey");
    });
    const again = await client.sendPrepared(node as any, group(cosignedPayment(account, fakeAddress(23))), {
      cosignerResolver: resolver,
    });
    assert.equal(again.outcome, "confirmed", "the listed rekey was not sent with a resolver");
    assert.deepEqual(calls, [], "the resolver was asked about a listed rekey");
  });

  it("resolves a target that may take the listed path after its base component, when it needs the cosigner", async () => {
    const net = new Network();
    const cosigner = net.add("alpha", [witnessRecord(WITNESS_A)]);
    const user = new CosignedUser([cosignedKey(account, WITNESS_A, true)]);
    user.pathFor = () => "spending_rekey";
    net.install(user.handle);
    const cosignerClient = net.client("alpha");
    const { resolver, calls } = recordingResolver(user, async () => ({ client: cosignerClient, componentKey: id(WITNESS_A) }));
    const result = await new SignerClient(SIGNER).sendPrepared(
      new FakeAlgod() as any,
      group(cosignedPayment(account, fakeAddress(23))),
      { cosignerResolver: resolver },
    );
    assert.equal(result.outcome, "confirmed", "the rekey was not sent");
    assert.equal(calls.length, 1, `resolver calls ${calls.length}`);
    assert.ok(calls[0].before.includes("/sign/component"), `resolved before the base component: ${calls[0].before.join(", ")}`);
    assert.equal(cosigner.count("/sign/component"), 1, "the cosigner was not asked");
  });

  it("a spend from an account with a rekey list is resolved up front", async () => {
    const net = new Network();
    const user = new CosignedUser([cosignedKey(account, WITNESS_A, true)]);
    net.install(user.handle);
    const { resolver, calls } = recordingResolver(user, async () => {
      throw new RangeError("no cosigner");
    });
    await assert.rejects(
      new SignerClient(SIGNER).sendPrepared(new FakeAlgod() as any, group(cosignedPayment(account)), { cosignerResolver: resolver }),
      RangeError,
    );
    assert.equal(calls.length, 1, `resolver calls ${calls.length}`);
    assert.deepEqual(user.approvalRequests(), [], `approval-bearing requests were made: ${user.paths.join(", ")}`);
  });

  it("a late resolution's failure is still a plain error", async () => {
    const net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_B)]);
    const user = new CosignedUser([cosignedKey(account, WITNESS_A, true)]);
    user.pathFor = () => "spending_rekey";
    net.install(user.handle);
    await assert.rejects(
      new SignerClient(SIGNER).sendPrepared(new FakeAlgod() as any, group(cosignedPayment(account, fakeAddress(23))), {
        cosignerResolver: new EndpointCosignerResolver(registry("alpha")),
      }),
      (error: unknown) => {
        assert.ok(error instanceof CosignerDiscoveryError, `error is ${String(error)}`);
        return true;
      },
    );
    assert.ok(user.paths.includes("/sign/component"), `asked ${user.paths.join(", ")}`);
    assert.ok(!user.paths.includes("/sign/assemble"), `asked ${user.paths.join(", ")}`);
  });

  it("resolves targets in the order of the witness keys they need", async () => {
    const net = new Network();
    const first = fakeAddress(25);
    const second = fakeAddress(26);
    const user = new CosignedUser([cosignedKey(first, WITNESS_C), cosignedKey(second, WITNESS_A)]);
    net.add("alpha", []);
    net.install(user.handle);
    const { resolver, calls } = recordingResolver(user, async () => {
      throw new RangeError("stop");
    });
    await assert.rejects(
      new SignerClient(SIGNER).sendPrepared(new FakeAlgod() as any, group(cosignedPayment(first), cosignedPayment(second)), {
        cosignerResolver: resolver,
      }),
      RangeError,
    );
    assert.deepEqual(calls.map((call) => call.index), [1], "the first key in order was not resolved first");
    // Discovery reports the first missing key in that order.
    await assert.rejects(
      new SignerClient(SIGNER).sendPrepared(new FakeAlgod() as any, group(cosignedPayment(first), cosignedPayment(second)), {
        cosignerResolver: new EndpointCosignerResolver(registry("alpha")),
      }),
      discoveryError(
        `cosigner discovery: no endpoint lists Witness Key ID ${id(WITNESS_A)} (${KEY_TYPE_WITNESS_FALCON1024}); endpoints: "alpha" ok`,
      ),
    );
  });

  it("resolves late targets in the order of the witness keys they need too", async () => {
    const net = new Network();
    const first = fakeAddress(25);
    const second = fakeAddress(26);
    // Both may take the listed path, so both are resolved after the base
    // component, which says each needs the cosigner.
    const user = new CosignedUser([cosignedKey(first, WITNESS_C, true), cosignedKey(second, WITNESS_A, true)]);
    user.pathFor = () => "spending_rekey";
    net.add("alpha", []);
    net.install(user.handle);
    const rekeys = () => group(cosignedPayment(first, fakeAddress(23)), cosignedPayment(second, fakeAddress(23)));
    const { resolver, calls } = recordingResolver(user, async () => {
      throw new RangeError("stop");
    });
    await assert.rejects(new SignerClient(SIGNER).sendPrepared(new FakeAlgod() as any, rekeys(), { cosignerResolver: resolver }), RangeError);
    assert.deepEqual(calls.map((call) => call.index), [1], "the first key in order was not resolved first");
    assert.ok(calls[0].before.includes("/sign/component"), `resolved before the base component: ${calls[0].before.join(", ")}`);
    // Discovery reports the first missing key in that order.
    await assert.rejects(
      new SignerClient(SIGNER).sendPrepared(new FakeAlgod() as any, rekeys(), {
        cosignerResolver: new EndpointCosignerResolver(registry("alpha")),
      }),
      discoveryError(
        `cosigner discovery: no endpoint lists Witness Key ID ${id(WITNESS_A)} (${KEY_TYPE_WITNESS_FALCON1024}); endpoints: "alpha" ok`,
      ),
    );
  });

  it("sends late cosigner requests in the order of their first target position", async () => {
    const net = new Network();
    const accounts = [fakeAddress(25), fakeAddress(26), fakeAddress(27)];
    // Position 0 and 2 need beta's key, position 1 alpha's: alpha's key is
    // resolved first, and beta is still asked first.
    const alpha = net.add("alpha", [witnessRecord(WITNESS_A)]);
    const beta = net.add("beta", [witnessRecord(WITNESS_B)]);
    const user = new CosignedUser([
      cosignedKey(accounts[0], WITNESS_B, true),
      cosignedKey(accounts[1], WITNESS_A, true),
      cosignedKey(accounts[2], WITNESS_B, true),
    ]);
    user.pathFor = () => "spending_rekey";
    const asked: string[] = [];
    for (const endpoint of [alpha, beta]) {
      const handle = endpoint.handle;
      endpoint.handle = (path, body) => {
        if (path === "/sign/component") asked.push(endpoint.alias);
        return handle(path, body);
      };
    }
    net.install(user.handle);
    const endpoints = new EndpointCosignerResolver(registry("alpha", "beta"));
    const resolvedFor: number[] = [];
    const resolver: CosignedCosignerResolver = async (item, options) => {
      resolvedFor.push(item.targetIndex);
      return endpoints.resolve(item, options);
    };
    const result = await new SignerClient(SIGNER).sendPrepared(
      new FakeAlgod() as any,
      group(...accounts.map((account) => cosignedPayment(account, fakeAddress(23)))),
      { cosignerResolver: resolver },
    );
    assert.equal(result.outcome, "confirmed", "the group was not sent");
    assert.deepEqual(resolvedFor, [1, 0, 2], `resolution order: ${resolvedFor.join(", ")}`);
    assert.deepEqual(asked, ["beta", "alpha"], `cosigner request order: ${asked.join(", ")}`);
    assert.deepEqual(beta.componentRequests[0].targets.map((item: any) => item.target_index), [0, 2], "beta's targets");
    await endpoints.close();
  });

  // The second account's cosigner key is another Falcon key, or an Ed25519
  // key with the first one's public key: either way it is routed to the
  // endpoint that lists it under its own key type, and its signature is taken
  // in that key type's scheme.
  for (const [name, secondHex, secondType] of [
    ["two Falcon cosigner keys", WITNESS_B, KEY_TYPE_WITNESS_FALCON1024],
    ["a Falcon and an Ed25519 cosigner key with one public key", WITNESS_A, KEY_TYPE_WITNESS_ED25519],
  ] as const) {
    it(`sends with an EndpointCosignerResolver, each target routed to its endpoint: ${name}`, async () => {
      const net = new Network();
      const first = fakeAddress(25);
      const second = fakeAddress(26);
      const alpha = net.add("alpha", [witnessRecord(WITNESS_A)]);
      const beta = net.add("beta", [witnessRecord(secondHex, secondType)]);
      const user = new CosignedUser([
        cosignedKey(first, WITNESS_A),
        cosignedKey(second, secondHex, false, secondType),
      ]);
      net.install(user.handle);
      const resolver = new EndpointCosignerResolver(registry("alpha", "beta"));
      const result = await new SignerClient(SIGNER).sendPrepared(
        new FakeAlgod() as any,
        group(cosignedPayment(first), cosignedPayment(second)),
        { cosignerResolver: resolver },
      );
      assert.equal(result.outcome, "confirmed", "the group was not sent");
      assert.equal(alpha.componentRequests.length, 1, "alpha was not asked once");
      assert.equal(beta.componentRequests.length, 1, "beta was not asked once");
      assert.deepEqual(alpha.componentRequests[0].targets.map((item: any) => [item.target_index, item.component_key]), [[0, id(WITNESS_A)]], "alpha's targets");
      assert.deepEqual(beta.componentRequests[0].targets.map((item: any) => [item.target_index, item.component_key]), [[1, id(secondHex, secondType)]], "beta's targets");
      await resolver.close();
    });
  }

  // A cosigner signature is taken only in the scheme of the account's
  // cosigner key type; in the other one's it is refused before assembly.
  for (const keyType of [KEY_TYPE_WITNESS_FALCON1024, KEY_TYPE_WITNESS_ED25519]) {
    for (const scheme of [KEY_TYPE_WITNESS_FALCON1024, KEY_TYPE_WITNESS_ED25519]) {
      const verdict = scheme === keyType ? "takes" : "refuses";
      it(`${verdict} a cosigner signature in scheme ${scheme} for an account whose cosigner key is ${keyType}`, async () => {
        const net = new Network();
        const account = fakeAddress(27);
        const endpoint = net.add("alpha", [witnessRecord(WITNESS_A, keyType)]);
        endpoint.signatureScheme = scheme;
        const user = new CosignedUser([cosignedKey(account, WITNESS_A, false, keyType)]);
        net.install(user.handle);
        const node = new FakeAlgod();
        const resolver = new EndpointCosignerResolver(registry("alpha"));
        const send = new SignerClient(SIGNER).sendPrepared(node as any, group(cosignedPayment(account)), {
          cosignerResolver: resolver,
        });
        if (scheme === keyType) {
          assert.equal((await send).outcome, "confirmed", "the group was not sent");
        } else {
          const want = `cosigner signature for target 0 used scheme "${scheme}", want "${keyType}"`;
          await assert.rejects(send, (error: unknown) => {
            assert.ok(errorText(error).includes(want), `error is ${errorText(error)}`);
            return true;
          });
          assert.ok(!user.paths.includes("/sign/assemble"), `assembled: ${user.paths.join(", ")}`);
          assert.equal(node.submitted.length, 0, "something was submitted");
        }
        assert.deepEqual(endpoint.componentRequests[0].targets.map((item: any) => item.component_key), [id(WITNESS_A, keyType)], "component key");
        await resolver.close();
      });
    }
  }
});

describe("the default cosigner resolver of a client created from a data directory", () => {
  const account = fakeAddress(21);
  let net: Network;
  let user: CosignedUser;
  let client: SignerClient;
  const options = { trustOnFirstUse: true, sshSetupTimeout: 4321, timeout: 8765 };

  beforeEach(() => {
    net = new Network();
    net.add("alpha", [witnessRecord(WITNESS_A)]);
    user = new CosignedUser([cosignedKey(account, WITNESS_A)]);
    net.install(user.handle);
    client = new SignerClient(SIGNER);
    rememberDataDirOrigin(client, registry("alpha"), options);
  });

  it("finds the cosigner in the registry when a send names none", async () => {
    const result = await client.sendPrepared(new FakeAlgod() as any, group(cosignedPayment(account)));
    assert.equal(result.outcome, "confirmed", "the group was not sent");
    assert.deepEqual(net.connects, ["alpha"], "the registry's cosigner was not connected");
    assert.equal(net.endpoints.get("alpha")?.count("/sign/component"), 1, "the cosigner was not asked");
    const used = net.connectOptions[0];
    assert.equal(used.trustOnFirstUse, true, "trustOnFirstUse is not the client's");
    assert.equal(used.sshSetupTimeout, 4321, "sshSetupTimeout is not the client's");
    assert.equal(used.timeout, 8765, "timeout is not the client's");
    await client.close();
  });

  it("is made once, kept, and closed with the client", async () => {
    await client.sendPrepared(new FakeAlgod() as any, group(cosignedPayment(account)));
    await client.sendPrepared(new FakeAlgod() as any, group(cosignedPayment(account)));
    assert.deepEqual(net.connects, ["alpha"], "the default resolver was made, or swept, again");
    assert.equal(net.endpoints.get("alpha")?.count("/keys"), 1, "the kept sweep was not reused");
    assert.deepEqual(net.closed, [], "a connection was closed before the client");
    await client.close();
    assert.deepEqual(net.closed, ["alpha"], "the cosigner connection was not closed with the client");
  });

  for (const usedFirst of [true, false]) {
    it(`is not made again once the client is closed${usedFirst ? "" : ", even if it was never used"}`, async () => {
      if (usedFirst) {
        await client.sendPrepared(new FakeAlgod() as any, group(cosignedPayment(account)));
      }
      await client.close();
      const connects = [...net.connects];
      const keysReads = net.endpoints.get("alpha")?.count("/keys");
      const approvals = user.approvalRequests().length;
      const node = new FakeAlgod();
      await assert.rejects(client.sendPrepared(node as any, group(cosignedPayment(account))), (error: unknown) => {
        assert.ok(!(error instanceof SignOutcomeUnknownError), `error is an unknown outcome: ${String(error)}`);
        assert.ok(!(error instanceof CosignerDiscoveryError), `discovery ran after close: ${String(error)}`);
        return true;
      });
      assert.deepEqual(net.connects, connects, "a cosigner connection was opened after close");
      assert.equal(net.endpoints.get("alpha")?.count("/keys"), keysReads, "a cosigner's keys were read after close");
      assert.equal(net.endpoints.get("alpha")?.count("/sign/component"), usedFirst ? 1 : 0, "the cosigner was asked after close");
      assert.equal(user.approvalRequests().length, approvals, "an approval-bearing request was made after close");
      assert.equal(node.submitted.length, 0, "something was submitted after close");
    });
  }

  it("serves the lower-level cosigned call too", async () => {
    const { signPreparedCosignedGroup } = await import("../src/client.js");
    const signed = await signPreparedCosignedGroup({ userClient: client, preparedGroup: group(cosignedPayment(account)) });
    assert.equal(signed.signedGroup.length, 1, "the group was not signed");
    assert.deepEqual(net.connects, ["alpha"], "the registry's cosigner was not connected");
    await client.close();
  });

  it("gives way to an explicit cosigner client or resolver", async () => {
    const explicit = net.client("alpha");
    const result = await client.sendPrepared(new FakeAlgod() as any, group(cosignedPayment(account)), {
      cosignerClient: explicit,
      cosignerComponentKey: id(WITNESS_A),
    });
    assert.equal(result.outcome, "confirmed", "the group was not sent with the explicit client");
    const { resolver, calls } = recordingResolver(user, async () => ({ client: explicit, componentKey: id(WITNESS_A) }));
    await client.sendPrepared(new FakeAlgod() as any, group(cosignedPayment(account)), { cosignerResolver: resolver });
    assert.equal(calls.length, 1, "the explicit resolver was not used");
    assert.deepEqual(net.connects, [], "discovery ran beside an explicit cosigner");
    await client.close();
  });

  it("a client not created from a data directory still asks for a cosigner", async () => {
    const plain = new SignerClient(SIGNER);
    await assert.rejects(
      plain.sendPrepared(new FakeAlgod() as any, group(cosignedPayment(account))),
      /cosignerClient or cosignerResolver is required/,
    );
    assert.deepEqual(net.connects, [], "a plain client ran discovery");
    await client.close();
  });
});

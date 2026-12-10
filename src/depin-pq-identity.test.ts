import { describe, expect, it } from "vitest";
import * as sdkModule from "@neuraiproject/neurai-depin-msg";
import sdkPackage from "@neuraiproject/neurai-depin-msg/package.json" with { type: "json" };
import { NeuraiESP32 } from "./NeuraiESP32.js";
import { createDepinDevicePqIdentity, depinPqOwnEntryEnvelope } from "./depin-pq-identity.js";
import { DepinDeviceError } from "./depin-errors.js";
import type { DeviceResponse, INeuraiTransport } from "./types.js";

// A device double that follows the PQ-mode firmware contract (the depin_pq_*
// verbs of src/protocol/Protocol.cpp in the NeuraiHW firmware) with the SDK's
// reference crypto: it rebuilds every preimage from structured fields and
// opens envelopes with a reception key the host never sees.

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const sdk: any = sdkModule;
const GENESIS = "000000c710413a4265a996d30c86043aedef6a563900f1bc43fea61d5b2dc77d";
const ROOT = "&POOL";
const TOKEN = "&POOL/CHAT";
const SKEY = "00112233445566778899aabbccddeeff";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const b64 = (s: string) => Uint8Array.from(Buffer.from(s, "base64"));
const [major, minor, patch] = String(sdkPackage.version).split(".").map(Number);
/** neurai-depin-msg 6.0.1 passes the envelope to signMessage and the header to openPayload. */
const SDK_HAS_EXTERNAL_PQ_READER = major > 6 || (major === 6 && (minor > 0 || patch >= 1));

const PING_PQ = {
  status: "success",
  device: "NeuraiHW",
  version: "0.1.0",
  firmware_version: "0.2.5",
  chip: "ESP32-S3",
  protocol_version: 2,
  capabilities: ["depin_identity", "depin_session_key", "depin_message_v3", "depin_rpc_v6", "depin_bulk_decrypt_b64", "depin_pq_v1"],
  depin_ecies_format: 3,
  depin_rpc_version: 6,
  depin_max_decrypt_bytes: 32768,
  depin_pq_rpc_version: 7,
  depin_pq_message_format: 4,
  depin_kem_suite: "ML-KEM-768",
};

async function world(options: { failOpen?: string } = {}) {
  const me = await sdk.createSoftwareIdentity({ privateKey: "66".repeat(32), network: "test", receive: { bip39Seed: "5e".repeat(64) } });
  const peer = await sdk.createSoftwareIdentity({ privateKey: "77".repeat(32), network: "test", receive: { bip39Seed: "6f".repeat(64) } });
  const third = await sdk.createSoftwareIdentity({
    addressType: "pq", pqSeed: "73".repeat(32), network: "test", receive: { bip39Seed: "7a".repeat(64) },
  });
  const pool = await sdk.createSoftwareIdentity({ addressType: "pq", pqSeed: "11".repeat(32), network: "test" });
  const myDestId = await sdk.depinDestinationId(me.address, "test");
  const context = {
    protocol: 7,
    network: GENESIS,
    pool_address: pool.address,
    pool_root: ROOT,
    instance_id: "22".repeat(32),
    membership_revision: "33".repeat(32),
  };
  const sent: Record<string, unknown>[] = [];
  const opened: { entries: number }[] = [];
  let sessionOpen = false;

  const ok = (fields: Record<string, unknown>) => ({ status: "success", ...fields }) as unknown as DeviceResponse;
  const fail = (message: string) => ({ status: "error", message }) as unknown as DeviceResponse;
  const contextOf = (c: Record<string, unknown>) =>
    sdk.depinMessageContextPQ(
      { token: c.token, senderAddress: c.sender, timestamp: c.timestamp, messageTypeByte: c.message_type },
      GENESIS
    );

  async function answer(c: Record<string, unknown>): Promise<DeviceResponse> {
    if (c.action === "ping") return PING_PQ as unknown as DeviceResponse;
    if (c.action === "depin_session_begin") {
      expect(c).toMatchObject({ mode: "pq", token: TOKEN, pool_root: ROOT, pool_address: pool.address });
      expect(c.pool_pubkey).toBeUndefined();
      sessionOpen = true;
      return ok({
        session: true, token: TOKEN, session_key: SKEY, expires_in_s: 900, max_session_s: 3600,
        rate_per_min: c.rate_per_min ?? 100, protocol_version: 2, mode: "pq", address: me.address, address_type: "legacy",
      });
    }
    if (c.action === "depin_session_end") {
      sessionOpen = false;
      return ok({});
    }
    // Like the firmware, the registration takes `address_type` without a session.
    if (c.action === "depin_kem_register") return ok({ tx: "aa", txid: "bb".repeat(32) });
    if (!sessionOpen || c.session_key !== SKEY) return fail("session_required");
    switch (c.action) {
      case "get_depin_kem_key":
        return ok({
          address: me.address, address_type: "legacy", suite: "ML-KEM-768", kem_pubkey: me.kemPublicKey,
          kem_key_id: me.kemKeyId, dest_id: hex(myDestId), genesis: GENESIS, network: "xna-test", mnemonic_words: 24,
        });
      case "depin_pq_sign_request": {
        let request = c.request as Record<string, unknown>;
        if (typeof c.message_b64 === "string") {
          expect(request.args).toEqual({});
          request = { ...request, args: { message: hex(b64(c.message_b64)) } };
        }
        if (request.address !== me.address || request.pool_address !== pool.address) return fail("wrong_sender");
        const hash = sdk.depinRequestHashPQ(c.method, request);
        return ok({ signature: await me.signMessage(`DEPIN-RPC-REQUEST-v7|${hash}`), request_hash: hash, op_count: 1 });
      }
      case "depin_pq_sign_message": {
        if (c.sender !== me.address) return fail("wrong_sender");
        if (c.token !== TOKEN) return fail("wrong_token");
        const digest = sdk.depinMessageDigestPQ(contextOf(c), b64(c.encrypted_payload_b64 as string));
        return ok({
          signature: await me.signMessage(`DEPIN-MSG-v4|${hex(digest)}`),
          message_hash: hex(Uint8Array.from(digest).reverse()),
          op_count: 1,
        });
      }
      case "depin_pq_open": {
        if (options.failOpen) return fail(options.failOpen);
        if (c.token !== TOKEN) return fail("wrong_token");
        const payload = b64(c.encrypted_payload_b64 as string);
        opened.push({ entries: sdk.parseDepinEnvelopePQ(payload).entries.length });
        try {
          const plain = await sdk.openDepinEnvelopePQ(
            payload, { destId: myDestId, publicKey: me.kemPublicKey, decapsulate: me.decapsulate }, contextOf(c)
          );
          if (!plain) return fail("not_for_us");
          return ok({ plaintext_b64: Buffer.from(plain).toString("base64"), op_count: 1 });
        } catch {
          return fail("not_authentic");
        }
      }
      default:
        return fail("Unknown action");
    }
  }

  const transport: INeuraiTransport = {
    connected: true,
    async open() {},
    async close() {},
    async sendCommand(command) {
      sent.push(command);
      return answer(command);
    },
    async sendCommandFinal(command) {
      return this.sendCommand(command);
    },
    async sendCommandHeartbeat(command) {
      return this.sendCommand(command);
    },
  };
  const device = new NeuraiESP32({ transport });
  const seal = async (text: string, recipients: { address: string; kemPublicKey: string }[], header = {}) => {
    const fields = { token: TOKEN, senderAddress: peer.address, timestamp: 1765000000, messageTypeByte: 2, ...header };
    const ctx = sdk.depinMessageContextPQ(fields, GENESIS);
    const entries = [];
    for (const r of recipients) {
      entries.push({ destId: await sdk.depinDestinationId(r.address, "test"), publicKey: Buffer.from(r.kemPublicKey, "hex") });
    }
    entries.sort((a, b) => Buffer.compare(Buffer.from(a.destId), Buffer.from(b.destId)));
    const payload: Uint8Array = sdk.sealDepinEnvelopePQ(new TextEncoder().encode(text), entries, ctx);
    const h = { token: fields.token, senderAddress: fields.senderAddress, timestamp: fields.timestamp, messageType: fields.messageTypeByte };
    return { payload, ctx, header: h };
  };
  const open = () =>
    createDepinDevicePqIdentity({ device, token: TOKEN, poolRoot: ROOT, poolAddress: pool.address, ratePerMin: 600 });
  return { me, peer, third, pool, context, device, sent, opened, seal, open, myDestId };
}

describe("NeuraiESP32 PQ-mode commands", () => {
  it("refuses firmware without the PQ mode", async () => {
    const { device, sent } = await world();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (device as any).pingInfo = { ...PING_PQ, capabilities: PING_PQ.capabilities.filter((c) => c !== "depin_pq_v1") };
    await expect(device.getDepinPqSupport()).rejects.toMatchObject({ code: "UNSUPPORTED_FIRMWARE" });
    expect(sent).toEqual([]);
  });

  it("sends the NKEM registration with the session key or the family", async () => {
    const { device, sent } = await world();
    await device.depinKemRegister({ txHex: "0100", prevTxHex: "0200", addressType: "strict_ecdsa" });
    expect(sent.at(-1)).toEqual({ action: "depin_kem_register", tx: "0100", prev_tx: "0200", address_type: "strict_ecdsa" });
  });
});

describe("createDepinDevicePqIdentity", () => {
  it("opens a PQ session and exposes the device's reception key", async () => {
    const { me, open, sent, myDestId } = await world();
    const identity = await open();
    expect(identity).toMatchObject({
      address: me.address, addressType: "legacy", network: "test", genesis: GENESIS,
      kemPublicKey: me.kemPublicKey, kemKeyId: me.kemKeyId, destId: hex(myDestId), receiveWarning: null, token: TOKEN,
    });
    expect(Object.isFrozen(identity)).toBe(true);
    expect(sent.map((c) => c.action)).toEqual(["ping", "depin_session_begin", "get_depin_kem_key"]);
    expect(sent[1].rate_per_min).toBe(600);
  });

  it("signs the RPC 7 requests the SDK builds and checks what the device signed", async () => {
    const { me, context, open, sent } = await world();
    const identity = await open();
    const sign = async (method: string, args: Record<string, unknown>, token = TOKEN, challenge = "") => {
      const request = sdk.createDepinRpcRequestPQ({
        method, context, token, address: me.address, challenge, args, outerHash: "ab".repeat(32),
      });
      const hash = sdk.depinRequestHashPQ(method, request);
      const text = `DEPIN-RPC-REQUEST-v7|${hash}`;
      const signature = await identity.signMessage(text, { kind: "rpc", protocol: 7, method, request, requestHash: hash });
      expect(await sdk.verifyDepinAddressMessage(text, signature, me.address, "test")).toBe(true);
      return { request, hash };
    };
    await sign("depinchallenge", { type: "receive" });
    // A cursor with bigints from a lossless JSON parser reaches the device as numbers.
    await sign("depinreceiveseq", {
      cursor: { version: 1, stream_id: "55".repeat(32), after_seq: 7n, scope: TOKEN, address: me.address, from_timestamp: 0n },
      limit: 50, from_timestamp: 0n,
    }, TOKEN, "44".repeat(32));
    // A submitted message travels beside the request, as Base64.
    await sign("depinsubmitmsg", { message: "00".repeat(40) }, "");
    const submit = sent.at(-1) as Record<string, unknown>;
    expect((submit.request as Record<string, unknown>).args).toEqual({});
    expect(submit.message_b64).toBe(Buffer.alloc(40).toString("base64"));

    // The text the SDK signs must be the request the device rebuilt.
    const { request, hash } = await sign("depinchallenge", { type: "receive" });
    await expect(
      identity.signMessage(`DEPIN-RPC-REQUEST-v7|${"00".repeat(32)}`, { kind: "rpc", protocol: 7, method: "depinchallenge", request, requestHash: hash })
    ).rejects.toMatchObject({ code: "DEVICE_MISMATCH" });
    await expect(identity.signMessage("anything", { kind: "rpc", method: "depinchallenge", request, requestHash: hash }))
      .rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
    await expect(identity.signMessage("anything")).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
  });

  it("signs a format-4 message from its envelope", async () => {
    const { me, peer, open } = await world();
    const identity = await open();
    const fields = { token: TOKEN, senderAddress: me.address, timestamp: 1765000000, messageTypeByte: 2 };
    const ctx = sdk.depinMessageContextPQ(fields, GENESIS);
    const entries = [me, peer].map((m) => ({ address: m.address, kemPublicKey: m.kemPublicKey }));
    const sorted = [];
    for (const r of entries) sorted.push({ destId: await sdk.depinDestinationId(r.address, "test"), publicKey: Buffer.from(r.kemPublicKey, "hex") });
    sorted.sort((a, b) => Buffer.compare(Buffer.from(a.destId), Buffer.from(b.destId)));
    const payload = sdk.sealDepinEnvelopePQ(new TextEncoder().encode("hola"), sorted, ctx);
    const digest = hex(sdk.depinMessageDigestPQ(ctx, payload));
    const text = `DEPIN-MSG-v4|${digest}`;
    const info = {
      kind: "message" as const, protocol: 7, format: 4, token: TOKEN, senderAddress: me.address, timestamp: 1765000000,
      messageType: 2, digest,
    };
    const signature = await identity.signMessage(text, { ...info, encryptedPayload: hex(payload) });
    expect(await sdk.verifyDepinAddressMessage(text, signature, me.address, "test")).toBe(true);
    // Another text than the device's digest, or an SDK that does not pass the envelope
    await expect(identity.signMessage(`DEPIN-MSG-v4|${"00".repeat(32)}`, { ...info, encryptedPayload: hex(payload) }))
      .rejects.toMatchObject({ code: "DEVICE_MISMATCH" });
    await expect(identity.signMessage(text, info)).rejects.toThrow(/6\.0\.1/);
  });

  it("sends the device only its own entry, and nothing for envelopes without one", async () => {
    const { me, peer, third, open, opened, seal, myDestId } = await world();
    const identity = await open();
    const all = [me, peer, third].map((m) => ({ address: m.address, kemPublicKey: m.kemPublicKey }));

    const group = await seal("para todos", all);
    const own = depinPqOwnEntryEnvelope(group.payload, myDestId) as Uint8Array;
    const parsed = sdk.parseDepinEnvelopePQ(own);
    expect(parsed.entries).toHaveLength(1);
    expect(hex(parsed.entries[0].destId)).toBe(hex(myDestId));
    expect(own.length).toBeLessThan(group.payload.length / 2);

    const plain = await identity.openPayload(group.payload, group.ctx, group.header);
    expect(new TextDecoder().decode(plain as Uint8Array)).toBe("para todos");
    expect(opened).toEqual([{ entries: 1 }]);

    // Not addressed to the device, or on another channel: the device is not asked.
    const others = await seal("no es para ti", all.slice(1));
    expect(await identity.openPayload(others.payload, others.ctx, others.header)).toBeNull();
    const elsewhere = await seal("otro canal", all, { token: "&POOL/OTHER" });
    expect(await identity.openPayload(elsewhere.payload, elsewhere.ctx, elsewhere.header)).toBeNull();
    expect(opened).toHaveLength(1);

    // A tampered envelope fails that message only; the SDK reads the code as such.
    const tampered = Uint8Array.from(group.payload);
    tampered[3] ^= 1; // commitment
    await expect(identity.openPayload(tampered, group.ctx, group.header)).rejects.toMatchObject({ code: "DEPIN_REPLY_DECRYPT" });
    // A forged header (another timestamp) gives another context: not authentic either.
    await expect(identity.openPayload(group.payload, group.ctx, { ...group.header, timestamp: group.header.timestamp + 1 }))
      .rejects.toMatchObject({ code: "DEPIN_REPLY_DECRYPT" });
    await expect(identity.openPayload(group.payload, group.ctx)).rejects.toThrow(/6\.0\.1/);
    expect(() => depinPqOwnEntryEnvelope(group.payload.subarray(0, 100), myDestId)).toThrow(DepinDeviceError);
  });

  it("lets session and link failures through, so a receive stops instead of skipping messages", async () => {
    const { me, open, seal } = await world({ failOpen: "rate_limited" });
    const identity = await open();
    const group = await seal("x", [{ address: me.address, kemPublicKey: me.kemPublicKey }]);
    const error = await identity.openPayload(group.payload, group.ctx, group.header).catch((e) => e);
    expect(error).toBeInstanceOf(Error);
    expect(error.code).toBeUndefined();
    expect(error.message).toBe("Device error: rate_limited");

    await identity.end();
    const afterEnd = await identity.signMessage("x", { kind: "rpc", protocol: 7, method: "depinchallenge", request: {} }).catch((e) => e);
    expect(afterEnd).toMatchObject({ code: "SESSION_REQUIRED" });
  });

  it("serializes every device call through the given queue", async () => {
    const { device, pool } = await world();
    let depth = 0;
    let calls = 0;
    const exclusive = async <T>(task: () => Promise<T>): Promise<T> => {
      expect(depth).toBe(0);
      depth++;
      calls++;
      try {
        return await task();
      } finally {
        depth--;
      }
    };
    const identity = await createDepinDevicePqIdentity({ device, token: TOKEN, poolRoot: ROOT, poolAddress: pool.address, exclusive });
    await identity.end();
    expect(calls).toBe(3);
  });

  it.runIf(SDK_HAS_EXTERNAL_PQ_READER)("builds and reads format 4 through the SDK with the device as the identity", async () => {
    const { me, peer, open, opened } = await world();
    const identity = await open();
    const recipients = [me, peer].map((m) => ({ address: m.address, kemPublicKey: m.kemPublicKey }));
    const built = await sdk.buildDepinMessagePQ({
      token: TOKEN, senderAddress: me.address, timestamp: 1765000300, messageType: "group", message: "desde el chip",
      recipients, signMessage: identity.signMessage, network: "test", expectedNetworkHash: GENESIS,
    });
    const parsed = await sdk.parseDepinMessage(built.hex, { expectedNetworkHash: GENESIS });
    const read = await sdk.validateAndDecryptDepinMessage(parsed, {
      network: "test", expectedNetworkHash: GENESIS, requestedToken: TOKEN, openPayload: identity.openPayload,
    });
    expect(read).toMatchObject({ ok: true, plaintext: "desde el chip", format: 4 });
    expect(opened).toEqual([{ entries: 1 }]);
  });
});

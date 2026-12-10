import { describe, expect, it } from "vitest";
import * as bitcoin from "bitcoinjs-lib";
import ecc from "@bitcoinerlab/secp256k1";
import * as sdkModule from "@neuraiproject/neurai-depin-msg";
import { NeuraiESP32 } from "./NeuraiESP32.js";
import { createDepinDeviceClient, type DepinJsonRpcRequest, type DepinJsonRpcTransport } from "./depin-client.js";
import type { DeviceResponse, INeuraiTransport } from "./types.js";

// A device double that follows the firmware contract (src/protocol/Protocol.cpp
// and DepinPool.cpp of the NeuraiHW firmware) using the SDK's reference crypto,
// and a pool double that answers like Neurai Core's RPC 6 service.

const GENESIS = "000000c710413a4265a996d30c86043aedef6a563900f1bc43fea61d5b2dc77d";
const ROOT = "&POOL";
const TOKEN = "&POOL/CHAT";
const POOL_PRIV = "55".repeat(32);
const DEVICE_PRIV = "66".repeat(32);
const PEER_PRIV = "77".repeat(32);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
// The doubles exercise SDK internals with loose objects; keep them untyped.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const sdk: any = sdkModule;

const PING = {
  status: "success",
  device: "NeuraiHW",
  version: "0.1.0",
  firmware_version: "0.2.0",
  chip: "ESP32-S3",
  protocol_version: 2,
  capabilities: ["depin_identity", "depin_session_key", "depin_message_v3", "depin_rpc_v6", "depin_bulk_decrypt_b64"],
  depin_ecies_format: 3,
  depin_rpc_version: 6,
  depin_max_decrypt_bytes: 32768,
};

async function world() {
  const pool = await sdk.createSoftwareIdentity({ privateKey: POOL_PRIV, network: "test" });
  const me = await sdk.createSoftwareIdentity({ privateKey: DEVICE_PRIV, network: "test" });
  const peer = await sdk.createSoftwareIdentity({ privateKey: PEER_PRIV, network: "test" });
  const served = {
    network: GENESIS,
    pool_pubkey: pool.publicKey,
    pool_root: ROOT,
    instance_id: "11".repeat(32),
    membership_revision: "22".repeat(32),
    membership_height: 100,
    membership_blockhash: "33".repeat(32),
  };
  const stored: Record<string, unknown>[] = [];
  const log: string[] = [];

  async function signedReply(method: string, request: Record<string, unknown>, body: unknown, boundTo?: { address: string; publicKey: string }) {
    const r: Record<string, unknown> = {
      ...served,
      protocol: 6,
      request_hash: sdk.depinRequestHash(method, request),
      body_kind: boundTo ? 1 : 0,
    };
    const bytes = new TextEncoder().encode(JSON.stringify(body));
    if (boundTo) {
      r.encrypted = hex(
        sdk.serializeEciesMessage(await sdk.eciesEncrypt(bytes, [boundTo], sdk.transportContext("reply", GENESIS)))
      );
    } else r.body = hex(bytes);
    r.poolsig = sdk.signRecoverableMessage(
      sdk.buildDepinRpcResponsePreimage({ method, reply: r, requestHash: r.request_hash }),
      POOL_PRIV
    );
    return r;
  }

  // Pool double: the JSON-RPC endpoint.
  const rpc: DepinJsonRpcTransport = async (call: DepinJsonRpcRequest) => {
    log.push(call.method);
    const request = call.params[0] as Record<string, unknown>;
    expect(request.protocol).toBe(6);
    const bound = request.address ? { address: request.address as string, publicKey: me.publicKey } : undefined;
    let body: unknown;
    switch (call.method) {
      case "depingetmsginfo":
        body = {
          enabled: true, token: ROOT, protocol: 6, depinpoolpkey: pool.publicKey, maxrecipients: 20,
          maxmessagesize: 1024, network: GENESIS, instance_id: served.instance_id,
          membership_revision: served.membership_revision, membership_height: 100,
          membership_blockhash: served.membership_blockhash, accepted_protocols: [6], ecies_formats: [3],
          // Fields of the descriptor since the node added the PQ mode (doc/depin-pq-mode.md §6.1).
          mode: "classic", max_signature_bytes: 80,
        };
        break;
      case "depinchallenge":
        body = { challenge: "44".repeat(32), type: "receive", expires_in: 60 };
        break;
      case "depingetancestorrecipients":
        body = {
          token: TOKEN, stop_at: ROOT, truncated: false, ancestors: [TOKEN, ROOT],
          recipients: [me, peer].map((i) => ({ address: i.address, pubkey: i.publicKey })), returned: 2,
        };
        break;
      case "depinsubmitmsg": {
        const envelope = sdk.deserializeEciesMessage(Buffer.from((request.args as { encrypted: string }).encrypted, "hex"));
        const opened = await sdk.eciesDecrypt(envelope, Buffer.from(POOL_PRIV, "hex"), sdk.transportContext("submit", GENESIS), pool.address);
        const messageHex = new TextDecoder().decode(opened as Uint8Array);
        const parsed = (await sdk.parseDepinMessage(messageHex, { expectedNetworkHash: GENESIS })) as Record<string, unknown>;
        stored.push({ ...parsed, hex: messageHex });
        body = { result: "success", hash: parsed.hash };
        break;
      }
      case "depinreceiveseq": {
        const rows = await Promise.all(stored.map(async (m, i) => ({
          hash: m.hash, token: m.token, sender: m.senderAddress, timestamp: m.timestamp,
          message_type: m.messageType, encrypted_payload_hex: m.encryptedPayloadHex,
          signature_hex: m.signatureHex, sender_pubkey_hex: (m.senderAddress === me.address ? me : peer).publicKey,
          sequence: i + 1,
        })));
        body = {
          messages: rows,
          has_more: false,
          cursor: { version: 1, stream_id: "55".repeat(32), after_seq: rows.length, scope: TOKEN, address: me.address, from_timestamp: 0 },
        };
        break;
      }
      default:
        throw new Error("unexpected " + call.method);
    }
    return { result: await signedReply(call.method, request, body, call.method === "depingetmsginfo" ? undefined : bound), error: null, id: call.id };
  };

  // Device double.
  let session: { key: string; token: string; root: string; poolKey: string } | null = null;
  let service: typeof served | null = null;
  let pending: { id: string; method: string; request: Record<string, unknown> } | null = null;
  const commands: Record<string, unknown>[] = [];
  const ok = (body: Record<string, unknown>) => ({ status: "success", ...body }) as unknown as DeviceResponse;
  const fail = (message: string) => ({ status: "error", message }) as DeviceResponse;

  async function handle(c: Record<string, any>): Promise<DeviceResponse> {
    commands.push(c);
    if (c.action === "ping") return PING as DeviceResponse;
    if (c.action === "depin_session_begin") {
      session = { key: "ab".repeat(16), token: c.token, root: c.pool_root, poolKey: c.pool_pubkey };
      return ok({ session: true, token: c.token, session_key: session.key, expires_in_s: 900, max_session_s: 3600, rate_per_min: 100, protocol_version: 2 });
    }
    if (c.action === "depin_session_end") { session = null; return ok({}); }
    if (c.action === "get_depin_identity") {
      return ok({ address: me.address, pubkey: me.publicKey, genesis: GENESIS, path: "m/44'/1'/100'/0/0", network: "xna-test", protocol_version: 2 });
    }
    if (!session || c.session_key !== session.key) return fail("session_required");
    if (c.action === "depin_prepare_rpc") {
      const input = c.request;
      const id = hex(crypto.getRandomValues(new Uint8Array(32)));
      const method = input.method;
      let request: Record<string, any>;
      if (method === "depingetmsginfo") {
        request = sdk.createDepinRpcRequest({ method, requestId: id, timestampMs: input.timestamp_ms });
      } else {
        if (!service) return fail("NotBootstrapped");
        let args: Record<string, unknown> = {};
        let token = session.token;
        let address = me.address;
        let challenge = "";
        if (method === "depinchallenge") args = { type: "receive" };
        else if (method === "depingetancestorrecipients") { args = { max_results: input.limit, stop_at: session.root }; address = ""; }
        else if (method === "depinreceiveseq") {
          challenge = input.challenge;
          args = { ...(input.cursor ? { cursor: input.cursor } : {}), limit: input.limit, from_timestamp: input.from_timestamp };
        } else if (method === "depinsubmitmsg") {
          const parsed = (await sdk.parseDepinMessage(input.message_hex, { expectedNetworkHash: GENESIS })) as Record<string, unknown>;
          const check = await sdk.verifyDepinReceivedMessage(parsed, { network: "test", expectedNetworkHash: GENESIS, senderPubKey: me.publicKey });
          if (parsed.senderAddress !== me.address || parsed.token !== session.token || !check.signatureValid) return fail("ScopeMismatch");
          args = { encrypted: (await sdk.wrapMessageForServer(input.message_hex, session.poolKey, me.address, GENESIS)).encrypted };
          token = "";
        } else return fail("BadArg");
        request = sdk.createDepinRpcRequest({ method, context: service, token, address, challenge, args, requestId: id, timestampMs: input.timestamp_ms });
        if (address) request.signature = sdk.signRecoverableMessage(sdk.buildDepinRpcRequestPreimage({ method, request }), DEVICE_PRIV);
      }
      pending = { id, method, request };
      return ok({ id, params: [request] });
    }
    if (c.action === "depin_open_reply") {
      if (!pending || c.reply?.id !== pending.id) return fail("BadJson");
      const verified = sdk.verifyDepinReply({ reply: c.reply.result, method: pending.method, request: pending.request, poolPublicKey: session.poolKey, expectedNetworkHash: GENESIS });
      const body = verified.kind === "bound" ? await sdk.openBoundReply(verified, me.openReply) : sdk.decodePlainReply(verified);
      const { body_kind, request_hash, poolsig, encrypted, body: _b, protocol, ...context } = c.reply.result;
      service = context;
      pending = null;
      return ok({ plaintext_b64: Buffer.from(JSON.stringify(body)).toString("base64"), op_count: 1 });
    }
    if (c.action === "depin_sign") {
      if (c.token !== session.token || c.sender !== me.address) return fail("wrong_sender");
      const fields = { token: c.token, senderAddress: c.sender, timestamp: c.timestamp, messageType: c.message_type === 1 ? "private" : "group", expectedNetworkHash: GENESIS, network: "test" };
      const digest = (await sdk.assembleDepinMessage({ ...fields, encryptedPayloadHex: Buffer.from(c.encrypted_payload_b64, "base64").toString("hex") }, "01".repeat(64))).messageHashBytes as string;
      const compact = ecc.sign(Buffer.from(digest, "hex"), Buffer.from(DEVICE_PRIV, "hex"));
      return ok({ signature: hex(bitcoin.script.signature.encode(Buffer.from(compact), 0x01).subarray(0, -1)), op_count: 1 });
    }
    if (c.action === "depin_decrypt_payload") {
      if (c.token !== session.token) return fail("bad_message_header");
      const env = sdk.deserializeEciesMessage(Buffer.from(c.encrypted_payload_b64, "base64"));
      const ctx = sdk.messageContext({ token: c.token, senderAddress: c.sender, timestamp: c.timestamp, messageTypeByte: c.message_type }, GENESIS);
      try {
        const plain = await sdk.eciesDecrypt(env, Buffer.from(DEVICE_PRIV, "hex"), ctx, me.address);
        if (!plain) return fail("not_for_us");
        return ok({ plaintext_b64: Buffer.from(plain).toString("base64"), op_count: 1 });
      } catch {
        return fail("not_for_us");
      }
    }
    return fail("Unknown action");
  }

  const transport: INeuraiTransport = {
    connected: true,
    async open() {},
    async close() {},
    sendCommand: (command) => handle(command as Record<string, any>),
    sendCommandFinal: (command) => handle(command as Record<string, any>),
    sendCommandHeartbeat: (command) => handle(command as Record<string, any>),
  };
  return { pool, me, peer, rpc: rpc as DepinJsonRpcTransport, transport, commands, log, stored };
}

async function connect(w: Awaited<ReturnType<typeof world>>) {
  return createDepinDeviceClient({
    device: new NeuraiESP32({ transport: w.transport }),
    sdk: sdk as never,
    rpc: w.rpc,
    token: TOKEN,
    poolRoot: ROOT,
    poolPubKey: w.pool.publicKey,
  });
}

describe("createDepinDeviceClient", () => {
  it("bootstraps through the device and exposes the verified pool", async () => {
    const w = await world();
    const client = await connect(w);
    expect(client.identity).toMatchObject({ address: w.me.address, publicKey: w.me.publicKey, genesis: GENESIS, network: "test" });
    expect(client.pool).toMatchObject({ maxRecipients: 20, maxMessageSize: 1024, poolRoot: ROOT });
    expect(w.commands.map((c) => c.action)).toEqual([
      "ping", "depin_session_begin", "get_depin_identity", "depin_prepare_rpc", "depin_open_reply",
    ]);
    expect(w.commands[1]).toMatchObject({ token: TOKEN, pool_root: ROOT, pool_pubkey: w.pool.publicKey });
  });

  it("sends a group message the pool accepts and receives it back", async () => {
    const w = await world();
    const client = await connect(w);
    const sent = await client.sendGroupMessage("hola grupo");
    expect(sent.recipientCount).toBe(2);
    expect(w.stored).toHaveLength(1);
    // Both holders can open it; the peer uses the SDK directly.
    const peerCheck = await sdk.validateAndDecryptDepinMessage(
      { ...w.stored[0], sender: w.me.address, message_type: "group", encrypted_payload_hex: w.stored[0].encryptedPayloadHex, signature_hex: w.stored[0].signatureHex, sender_pubkey_hex: w.me.publicKey },
      { network: "test", expectedNetworkHash: GENESIS, privateKey: PEER_PRIV, requestedToken: TOKEN }
    );
    expect(peerCheck.plaintext).toBe("hola grupo");

    const page = await client.receive();
    expect(page.rejected).toBe(0);
    expect(page.messages).toEqual([
      expect.objectContaining({ ok: true, content: "hola grupo", sender: w.me.address, messageType: "group", sequence: 1, hash: sent.hash }),
    ]);
    expect(page.cursor.after_seq).toBe(1);
    expect(w.log).toEqual(["depingetmsginfo", "depingetancestorrecipients", "depinsubmitmsg", "depinchallenge", "depinreceiveseq"]);
  });

  it("sends a private message only to the selected holder", async () => {
    const w = await world();
    const client = await connect(w);
    await client.sendPrivateMessage(w.peer.address, "solo para ti");
    const stored = w.stored[0] as { encryptedPayloadHex: string; messageType: string };
    expect(stored.messageType).toBe("private");
    expect(sdk.deserializeEciesMessage(Buffer.from(stored.encryptedPayloadHex, "hex")).recipientKeys.size).toBe(2);
  });

  it("marks a forged row as rejected without asking the device to open it", async () => {
    const w = await world();
    const client = await connect(w);
    await client.sendGroupMessage("original");
    const row = w.stored[0] as Record<string, string>;
    row.signatureHex = row.signatureHex.slice(0, -2) + (row.signatureHex.endsWith("00") ? "01" : "00");
    const before = w.commands.filter((c) => c.action === "depin_decrypt_payload").length;
    const page = await client.receive();
    expect(page.rejected).toBe(1);
    expect(page.messages[0]).toMatchObject({ ok: false, content: null });
    expect(w.commands.filter((c) => c.action === "depin_decrypt_payload").length).toBe(before);
  });

  it("refuses a pool that is not the pinned one", async () => {
    const w = await world();
    const other = await sdk.createSoftwareIdentity({ privateKey: "88".repeat(32), network: "test" });
    await expect(
      createDepinDeviceClient({
        device: new NeuraiESP32({ transport: w.transport }),
        sdk: sdk as never,
        rpc: w.rpc,
        token: TOKEN,
        poolRoot: ROOT,
        poolPubKey: other.publicKey,
      })
    ).rejects.toThrow();
    // The session is closed again after the failed bootstrap.
    expect(w.commands.at(-1)?.action).toBe("depin_session_end");
  });

  it("refuses a node reply for another request id", async () => {
    const w = await world();
    const client = await connect(w);
    const rpc = w.rpc;
    w.rpc = async (call) => ({ ...(await rpc(call)) as object, id: "00".repeat(32) });
    const broken = await createDepinDeviceClient({
      device: new NeuraiESP32({ transport: w.transport }),
      sdk: sdk as never,
      rpc: w.rpc,
      token: TOKEN,
      poolRoot: ROOT,
      poolPubKey: w.pool.publicKey,
    }).catch((e) => e);
    expect(broken).toMatchObject({ code: "POOL_ERROR" });
    expect(client.identity.address).toBe(w.me.address);
  });

  it("accepts the proxy form without a JSON-RPC envelope", async () => {
    const w = await world();
    const rpc = w.rpc;
    w.rpc = async (call) => ({ result: ((await rpc(call)) as { result: unknown }).result });
    const client = await connect(w);
    await client.sendGroupMessage("via proxy");
    const page = await client.receive();
    expect(page.messages[0]).toMatchObject({ ok: true, content: "via proxy" });
    // The device always receives a complete envelope with its own id.
    const opens = w.commands.filter((c) => c.action === "depin_open_reply");
    expect(opens.every((c) => (c.reply as { error: unknown; id: string }).error === null && typeof (c.reply as { id: string }).id === "string")).toBe(true);
  });

  it("surfaces a proxy error", async () => {
    const w = await world();
    const rpc = w.rpc;
    let failing = false;
    w.rpc = async (call) => (failing ? { error: "No healthy RPC node available" } : rpc(call));
    const client = await connect(w);
    failing = true;
    await expect(client.receive()).rejects.toMatchObject({ code: "POOL_ERROR" });
  });

  // What Neurai Core answers to an RPC 6 request when the pool runs the PQ mode.
  const PQ_POOL_ERROR = {
    code: -8,
    message: "DePIN unsupported_protocol: this pool serves protocol 7 (pq mode)",
    data: { depin_error: "unsupported_protocol", expected_protocol: 7, mode: "pq" },
  };

  it("stops at a PQ-mode pool without following its hint", async () => {
    const w = await world();
    const calls: DepinJsonRpcRequest[] = [];
    w.rpc = async (call) => {
      calls.push(call);
      return { result: null, error: PQ_POOL_ERROR, id: call.id };
    };
    const error = await connect(w).catch((e) => e);
    expect(error).toMatchObject({ code: "UNSUPPORTED_POOL_MODE" });
    expect(error.message).toContain("protocol 7 (pq mode)");
    // One RPC 6 bootstrap, no retry with protocol 7, and the unsigned answer never reaches the device.
    expect(calls).toHaveLength(1);
    expect((calls[0].params[0] as { protocol: number }).protocol).toBe(6);
    expect(w.commands.some((c) => c.action === "depin_open_reply")).toBe(false);
    expect(w.commands.at(-1)?.action).toBe("depin_session_end");
  });

  it("recognises a PQ-mode pool behind the proxy", async () => {
    const w = await world();
    w.rpc = async () => ({ error: PQ_POOL_ERROR });
    await expect(connect(w)).rejects.toMatchObject({ code: "UNSUPPORTED_POOL_MODE" });
  });

  it("keeps other unsupported_protocol answers as pool errors", async () => {
    const w = await world();
    w.rpc = async () => ({ error: { ...PQ_POOL_ERROR, data: { depin_error: "unsupported_protocol", expected_protocol: 6, mode: "classic" } } });
    await expect(connect(w)).rejects.toMatchObject({ code: "POOL_ERROR" });
  });

  it("requires an SDK that speaks RPC 6", async () => {
    const w = await world();
    await expect(
      createDepinDeviceClient({
        device: new NeuraiESP32({ transport: w.transport }),
        sdk: { ...sdk, DEPIN_RPC_PROTOCOL: 5 } as never,
        rpc: w.rpc,
        token: TOKEN,
        poolRoot: ROOT,
        poolPubKey: w.pool.publicKey,
      })
    ).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
    expect(w.commands).toHaveLength(0);
  });
});

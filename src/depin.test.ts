import { describe, expect, it } from "vitest";
import { NeuraiESP32 } from "./NeuraiESP32.js";
import { DepinDeviceError } from "./depin-errors.js";
import type { DeviceResponse, INeuraiTransport } from "./types.js";

/**
 * Transport double: replies to each command from a scripted queue and records
 * what was sent, so the tests can assert the exact wire payloads.
 */
function createMockTransport(replies: DeviceResponse[]) {
  const sent: Record<string, unknown>[] = [];
  const queue = [...replies];

  const transport: INeuraiTransport = {
    connected: true,
    async open() {},
    async close() {},
    async sendCommand(command) {
      sent.push(command);
      const next = queue.shift();
      if (!next) throw new Error("Mock transport: no scripted reply left");
      return next;
    },
    async sendCommandFinal(command) {
      return this.sendCommand(command);
    },
    async sendCommandHeartbeat(command) {
      return this.sendCommand(command);
    },
  };

  return { transport, sent };
}

const TOKEN = "&POOL/CHAT";
const ROOT = "&POOL";
const POOL_KEY = "02" + "cd".repeat(32);
const ADDRESS = "tLegacyDepinAddressxxxxxxxxxxxxxxx";
const PUBKEY = "02" + "ab".repeat(32);
const SKEY = "00112233445566778899aabbccddeeff";

const PING_V6 = {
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
} as DeviceResponse;

const SESSION = {
  status: "success",
  session: true,
  token: TOKEN,
  session_key: SKEY,
  expires_in_s: 900,
  max_session_s: 3600,
  rate_per_min: 100,
  protocol_version: 2,
} as DeviceResponse;

async function deviceWithSession(replies: DeviceResponse[]) {
  const mock = createMockTransport([PING_V6, SESSION, ...replies]);
  const device = new NeuraiESP32({ transport: mock.transport });
  await device.depinSessionBegin({ token: TOKEN, poolPubKey: POOL_KEY, poolRoot: ROOT });
  mock.sent.splice(0, 2);
  return { device, sent: mock.sent };
}

describe("getDepinSupport", () => {
  it("accepts firmware advertising RPC 6 and format 3", async () => {
    const { transport } = createMockTransport([PING_V6]);
    await expect(new NeuraiESP32({ transport }).getDepinSupport()).resolves.toEqual({ maxDecryptBytes: 32768 });
  });

  it.each([
    ["no v6 capability", { capabilities: ["depin_identity", "depin_session_key", "depin_message_v3", "depin_bulk_decrypt_b64"] }],
    ["RPC 5", { depin_rpc_version: 5 }],
    ["format 2", { depin_ecies_format: 2 }],
    ["no decrypt limit", { depin_max_decrypt_bytes: undefined }],
  ])("rejects firmware with %s before any DePIN command", async (_label, patch) => {
    const { transport, sent } = createMockTransport([{ ...PING_V6, ...patch } as DeviceResponse]);
    const device = new NeuraiESP32({ transport });
    await expect(
      device.depinSessionBegin({ token: TOKEN, poolPubKey: POOL_KEY, poolRoot: ROOT })
    ).rejects.toMatchObject({ code: "UNSUPPORTED_FIRMWARE" });
    expect(sent.map((c) => c.action)).toEqual(["ping"]);
  });
});

describe("depinSessionBegin", () => {
  it("pins the pool and caches the capability key", async () => {
    const { transport, sent } = createMockTransport([PING_V6, SESSION]);
    const device = new NeuraiESP32({ transport });
    const session = await device.depinSessionBegin({
      token: TOKEN,
      poolPubKey: POOL_KEY,
      poolRoot: ROOT,
      addressType: "strict_ecdsa",
      ttlMinutes: 30,
      ratePerMin: 20,
    });
    expect(session.session_key).toBe(SKEY);
    expect(device.getDepinSessionKey()).toBe(SKEY);
    expect(sent[1]).toEqual({
      action: "depin_session_begin",
      token: TOKEN,
      pool_pubkey: POOL_KEY,
      pool_root: ROOT,
      address_type: "strict_ecdsa",
      ttl_minutes: 30,
      rate_per_min: 20,
    });
  });

  it("rejects a malformed pool key locally", async () => {
    const { transport, sent } = createMockTransport([PING_V6]);
    await expect(
      new NeuraiESP32({ transport }).depinSessionBegin({ token: TOKEN, poolPubKey: "04" + "00".repeat(32), poolRoot: ROOT })
    ).rejects.toBeInstanceOf(DepinDeviceError);
    expect(sent).toHaveLength(1);
  });

  it("requires the device to return a capability key", async () => {
    const { transport } = createMockTransport([PING_V6, { ...SESSION, session_key: undefined } as DeviceResponse]);
    await expect(
      new NeuraiESP32({ transport }).depinSessionBegin({ token: TOKEN, poolPubKey: POOL_KEY, poolRoot: ROOT })
    ).rejects.toMatchObject({ code: "UNSUPPORTED_FIRMWARE" });
  });

  it("surfaces a declined approval", async () => {
    const { transport } = createMockTransport([PING_V6, { status: "error", message: "user_declined" }]);
    await expect(
      new NeuraiESP32({ transport }).depinSessionBegin({ token: TOKEN, poolPubKey: POOL_KEY, poolRoot: ROOT })
    ).rejects.toThrow(/user_declined/);
  });
});

describe("session-scoped commands", () => {
  it("refuse to run without a session", async () => {
    const { transport, sent } = createMockTransport([]);
    const device = new NeuraiESP32({ transport });
    await expect(device.depinPrepareRpc({ method: "depinchallenge", timestamp_ms: 1 })).rejects.toMatchObject({
      code: "SESSION_REQUIRED",
    });
    await expect(device.depinOpenReply({})).rejects.toMatchObject({ code: "SESSION_REQUIRED" });
    expect(sent).toHaveLength(0);
  });

  it("depinPrepareRpc forwards the request and validates the reply", async () => {
    const id = "ab".repeat(32);
    const { device, sent } = await deviceWithSession([
      { status: "success", id, params: [{ protocol: 6 }] } as DeviceResponse,
      { status: "success", id: "nope", params: [] } as DeviceResponse,
    ]);
    const request = { method: "depinreceiveseq", timestamp_ms: 5, challenge: "11".repeat(32), limit: 2, from_timestamp: 0 } as const;
    await expect(device.depinPrepareRpc(request)).resolves.toMatchObject({ id });
    expect(sent[0]).toEqual({ action: "depin_prepare_rpc", request, session_key: SKEY });
    await expect(device.depinPrepareRpc(request)).rejects.toMatchObject({ code: "DEVICE_PROTOCOL" });
  });

  it("depinOpenReply sends the complete JSON-RPC reply", async () => {
    const reply = { result: { protocol: 6 }, error: null, id: "ab".repeat(32) };
    const { device, sent } = await deviceWithSession([
      { status: "success", plaintext_b64: "e30=", op_count: 3 } as DeviceResponse,
    ]);
    await expect(device.depinOpenReply(reply)).resolves.toMatchObject({ plaintext_b64: "e30=" });
    expect(sent[0]).toEqual({ action: "depin_open_reply", reply, session_key: SKEY });
  });

  it("depinSign sends the header and the payload as Base64", async () => {
    const { device, sent } = await deviceWithSession([{ status: "success", signature: "3044", op_count: 1 } as DeviceResponse]);
    await device.depinSign({ token: TOKEN, sender: ADDRESS, timestamp: 1700000000, messageType: 2, encryptedPayloadHex: "0003ff" });
    expect(sent[0]).toEqual({
      action: "depin_sign",
      token: TOKEN,
      sender: ADDRESS,
      timestamp: 1700000000,
      message_type: 2,
      encrypted_payload_b64: Buffer.from("0003ff", "hex").toString("base64"),
      session_key: SKEY,
    });
  });

  it("depinDecryptPayload sends the signed header with the envelope", async () => {
    const { device, sent } = await deviceWithSession([{ status: "error", message: "not_for_us" }]);
    await expect(
      device.depinDecryptPayload({ token: TOKEN, sender: ADDRESS, timestamp: 9, messageType: 1, encryptedPayloadHex: "0003aa" })
    ).rejects.toThrow(/not_for_us/);
    expect(sent[0]).toMatchObject({
      action: "depin_decrypt_payload",
      token: TOKEN,
      sender: ADDRESS,
      timestamp: 9,
      message_type: 1,
      encrypted_payload_b64: Buffer.from("0003aa", "hex").toString("base64"),
    });
  });

  it("rejects payloads above the advertised limit or not in hex before USB I/O", async () => {
    const { device, sent } = await deviceWithSession([]);
    await expect(device.depinDecrypt("00".repeat(32769))).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
    await expect(device.depinDecrypt("0003ZZ")).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
    expect(sent).toHaveLength(0);
  });
});

describe("identity and session lifecycle", () => {
  it("getDepinIdentity prompts outside a session and reuses the session inside one", async () => {
    const identity = {
      status: "success",
      address: ADDRESS,
      genesis: "00".repeat(32),
      pubkey: PUBKEY,
      path: "m/44'/1'/100'/0/0",
      network: "xna-test",
      protocol_version: 2,
    } as DeviceResponse;
    const outside = createMockTransport([identity]);
    await new NeuraiESP32({ transport: outside.transport }).getDepinIdentity({ addressType: "strict_ecdsa" });
    expect(outside.sent[0]).toEqual({ action: "get_depin_identity", address_type: "strict_ecdsa" });

    const { device, sent } = await deviceWithSession([identity, identity]);
    await device.getDepinIdentity();
    expect(sent[0]).toEqual({ action: "get_depin_identity", session_key: SKEY });
    await device.getDepinIdentity({ addressType: "legacy" });
    expect(sent[1]).toEqual({ action: "get_depin_identity", session_key: SKEY });
  });

  it("asks for another family's identity outside the open session", async () => {
    // The device answers a request with the key for the session's family: a PQ
    // wallet sharing the link with a Legacy session would get the Legacy identity.
    const { device, sent } = await deviceWithSession([
      { status: "success", address: "tpq1z", pubkey: "", path: "m_pq/100'/1'/100'/0'/0'" } as DeviceResponse,
      { status: "error", message: "user_declined" },
      { status: "error", message: "user_declined" },
    ]);
    await device.getDepinIdentity({ addressType: "strict_pq" });
    expect(sent[0]).toEqual({ action: "get_depin_identity", address_type: "strict_pq" });
    await expect(device.getDepinKemKey({ addressType: "strict_pq" })).rejects.toThrow();
    expect(sent[1]).toEqual({ action: "get_depin_kem_key", address_type: "strict_pq" });
    await expect(device.depinKemRegister({ txHex: "01", prevTxHex: "02", addressType: "strict_ecdsa" })).rejects.toThrow();
    expect(sent[2]).toEqual({ action: "depin_kem_register", tx: "01", prev_tx: "02", address_type: "strict_ecdsa" });
    // The session itself is untouched.
    expect(device.getDepinSessionKey()).toBe(SKEY);
  });

  it("takes the session's family from the device and forgets it with the key", async () => {
    const mock = createMockTransport([
      PING_V6,
      { ...SESSION, address_type: "strict_ecdsa" } as DeviceResponse,
      { status: "error", message: "user_declined" },
      { status: "success" } as DeviceResponse,
      { status: "error", message: "user_declined" },
    ]);
    const device = new NeuraiESP32({ transport: mock.transport });
    // Asked for Legacy, the device reports the family it opened.
    await device.depinSessionBegin({ token: TOKEN, poolPubKey: POOL_KEY, poolRoot: ROOT });
    await expect(device.getDepinKemKey()).rejects.toThrow();
    expect(mock.sent[2]).toEqual({ action: "get_depin_kem_key", address_type: "strict_ecdsa", session_key: SKEY });
    await device.depinSessionEnd();
    // A restored key of unknown family goes with any request, as before.
    device.setDepinSessionKey(SKEY);
    await expect(device.getDepinKemKey({ addressType: "strict_pq" })).rejects.toThrow();
    expect(mock.sent[4]).toEqual({ action: "get_depin_kem_key", address_type: "strict_pq", session_key: SKEY });
  });

  it("depinSessionStatus clears the key when the session is gone", async () => {
    const { device } = await deviceWithSession([{ status: "success", active: false } as DeviceResponse]);
    await device.depinSessionStatus();
    expect(device.getDepinSessionKey()).toBeNull();
  });

  it("depinSessionEnd forgets the key only after the device confirms", async () => {
    const { device, sent } = await deviceWithSession([
      { status: "error", message: "busy" },
      { status: "success" } as DeviceResponse,
    ]);
    await expect(device.depinSessionEnd()).rejects.toThrow();
    expect(device.getDepinSessionKey()).toBe(SKEY);
    await device.depinSessionEnd();
    expect(device.getDepinSessionKey()).toBeNull();
    expect(sent[1]).toEqual({ action: "depin_session_end", session_key: SKEY });
  });

  it("depinSignDigest is not session-gated", async () => {
    const { transport, sent } = createMockTransport([
      { status: "success", signature: "3044", pubkey: PUBKEY } as DeviceResponse,
    ]);
    await new NeuraiESP32({ transport }).depinSignDigest("11".repeat(32));
    expect(sent[0]).toEqual({ action: "depin_sign_digest", digest: "11".repeat(32) });
  });
});

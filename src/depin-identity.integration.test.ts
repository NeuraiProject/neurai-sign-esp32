import { describe, expect, it, vi } from "vitest";
import { Buffer } from "buffer";
import * as bitcoin from "bitcoinjs-lib";
import ecc from "@bitcoinerlab/secp256k1";
import {
  clearDepinMessages,
  eciesEncrypt,
  listDepinSectionsPrivate,
  receiveDepinMessages,
  requestDepinChallenge,
  serializeEciesMessage,
  transportContext,
  type HolderIdentity,
} from "@neuraiproject/neurai-depin-msg";
import { NeuraiESP32 } from "./NeuraiESP32.js";
import { createDepinDeviceIdentity } from "./depin-identity.js";
import { getNetwork } from "./networks.js";
import type {
  DeviceResponse,
  DepinSessionPermission,
  INeuraiTransport,
} from "./types.js";

const DEVICE_PRIV = Buffer.from("aa".repeat(32), "hex");
const DEVICE_PUB = Buffer.from(ecc.pointFromScalar(DEVICE_PRIV, true)!);
const DEVICE_PUB_HEX = DEVICE_PUB.toString("hex");
const DEVICE_ADDRESS = bitcoin.payments.p2pkh({
  pubkey: DEVICE_PUB,
  network: getNetwork("xna-test"),
}).address!;

const TOKEN = "&TEST/SEC";
const CHALLENGE = "ab".repeat(32);
const SESSION_KEY = "cafe".repeat(8);
const context = {
  network: "aa".repeat(32),
  pool_pubkey: Buffer.from(ecc.pointFromScalar(Buffer.from("66".repeat(32), "hex"), true)!).toString("hex"),
  pool_root: "&TEST",
  instance_id: "11".repeat(32),
  membership_revision: "22".repeat(32),
  membership_height: 10,
  membership_blockhash: "33".repeat(32),
};

// Establish a protocol 2 session. All subsequent commands are recorded so a
// fallback to a legacy signing or decryption command fails the test.
async function openIdentity() {
  const permissions: DepinSessionPermission[] = ["receive", "admin"];
  const actions: unknown[] = [];
  let sessionOpen = false;
  const transport: INeuraiTransport = {
    connected: true,
    async open() {},
    async close() {},
    async sendCommand(command: Record<string, unknown>): Promise<DeviceResponse> {
      actions.push(command.action);
      switch (command.action) {
        case "ping":
          return {
            status: "ok", device: "NeuraiHW", version: "0.5.12",
            firmware_version: "t", chip: "esp32s3", protocol_version: 2,
            capabilities: [
              "depin_identity", "depin_message", "depin_auth_sign",
              "depin_session_key", "depin_session_permissions",
            ],
            depin_max_decrypt_bytes: 32768,
          } as unknown as DeviceResponse;
        case "depin_session_begin":
          sessionOpen = true;
          return {
            status: "ok", session: true, token: command.token as string,
            session_key: SESSION_KEY, expires_in_s: 900, max_session_s: 3600,
            rate_per_min: 20, protocol_version: 2,
          } as unknown as DeviceResponse;
        case "depin_session_status":
          return {
            status: "ok", active: sessionOpen,
            ...(sessionOpen ? { token: TOKEN, expires_in_s: 900, permissions } : {}),
          } as unknown as DeviceResponse;
        case "depin_session_end":
          sessionOpen = false;
          return { status: "ok" } as DeviceResponse;
        case "get_depin_identity":
          return {
            status: "ok", address: DEVICE_ADDRESS, pubkey: DEVICE_PUB_HEX,
            path: "m/44'/1'/100'/0/0", network: "xna-test", protocol_version: 2,
          } as unknown as DeviceResponse;
        default:
          throw new Error(`Unexpected action ${String(command.action)}`);
      }
    },
    async sendCommandFinal(c) { return this.sendCommand(c); },
    async sendCommandHeartbeat(c) { return this.sendCommand(c); },
  };
  const device = new NeuraiESP32({ transport });
  const identity = await createDepinDeviceIdentity(device, {
    token: TOKEN, expectedNetwork: "test", sessionPermissions: permissions,
  });
  actions.length = 0;
  return { identity, actions };
}

describe("SDK 5 with protocol 2 firmware", () => {
  it("rejects private RPC 6 requests before signing or contacting the pool", async () => {
    const { identity, actions } = await openIdentity();
    const rpc = { call: vi.fn(async () => { throw new Error("unexpected RPC"); }) };
    // JavaScript callers can supply the historical adapter despite the incompatible signing contexts.
    // @ts-expect-error Protocol 2 cannot implement HolderIdentity.signMessage for RPC 6.
    const holder: HolderIdentity = identity;
    const params = { rpc, context, identity: holder };
    const unsupported = { code: "UNSUPPORTED_PROTOCOL" };

    await expect(requestDepinChallenge({ ...params, token: TOKEN })).rejects.toMatchObject(unsupported);
    await expect(receiveDepinMessages({
      ...params, token: TOKEN, challenge: CHALLENGE, network: "test",
    })).rejects.toMatchObject(unsupported);
    await expect(listDepinSectionsPrivate({ ...params, scope: TOKEN, challenge: CHALLENGE })).rejects.toMatchObject(unsupported);
    await expect(clearDepinMessages({ ...params, scope: TOKEN, challenge: CHALLENGE, mode: "all" })).rejects.toMatchObject(unsupported);
    expect(actions).toEqual([]);
    expect(rpc.call).not.toHaveBeenCalled();
  });

  it("rejects an SDK 5 reply encrypted for the device before issuing a decrypt command", async () => {
    const { identity, actions } = await openIdentity();
    const envelope = await eciesEncrypt(
      Buffer.from("test reply"), [identity.publicKey], transportContext("reply", context.network),
    );
    const encrypted = Buffer.from(serializeEciesMessage(envelope)).toString("hex");
    expect(encrypted.startsWith("0003")).toBe(true);
    await expect(identity.openReply(encrypted)).rejects.toMatchObject({ code: "UNSUPPORTED_PROTOCOL" });
    expect(actions).toEqual([]);
  });
});

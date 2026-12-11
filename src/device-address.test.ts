import { describe, expect, it } from "vitest";
import { NeuraiESP32 } from "./NeuraiESP32.js";
import type { DeviceResponse, INeuraiTransport } from "./types.js";
import {
  ORACLE_PQ_ADDRESS_TESTNET,
  ORACLE_PQ_ADDRESS_TESTNET_OLD,
  ORACLE_PQ_COMMITMENT_HEX,
  ORACLE_PQ_PUBKEY_HEX,
  ORACLE_PQ_V2_ADDRESS_TESTNET,
  ORACLE_PQ_V2_COMMITMENT_HEX,
} from "./pq-address.fixtures.js";

function deviceWith(replies: DeviceResponse[]) {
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
  return { device: new NeuraiESP32({ transport }), sent };
}

const PQ_PATH = "m_pq/100'/1'/0'/0'/0'";

describe("getAddress (PQ mode)", () => {
  it("reads the snake_case fields of firmware up to 0.2.7 and derives its tnc1p… address", async () => {
    // What NeuraiHW Protocol.cpp handleGetAddress sent in PQ mode up to 0.2.7.
    const { device } = deviceWith([
      {
        status: "success",
        type: "pq",
        pubkey: ORACLE_PQ_PUBKEY_HEX,
        path: PQ_PATH,
        auth_type: 1,
        witness_script: "51",
      } as DeviceResponse,
    ]);
    const res = await device.getAddress();
    expect(res.address).toBe(ORACLE_PQ_ADDRESS_TESTNET);
    expect(res.authType).toBe(1);
    expect(res.witnessScript).toBe("51");
    expect(res.witnessVersion).toBe(1);
    expect(res.commitment).toBe(ORACLE_PQ_COMMITMENT_HEX);
  });

  it("uses a non-default witness_script sent in snake_case", async () => {
    const { device } = deviceWith([
      {
        status: "success",
        type: "pq",
        pubkey: ORACLE_PQ_PUBKEY_HEX,
        path: PQ_PATH,
        auth_type: 1,
        witness_script: "52",
      } as DeviceResponse,
    ]);
    const res = await device.getAddress();
    expect(res.witnessScript).toBe("52");
    expect(res.address).not.toBe(ORACLE_PQ_ADDRESS_TESTNET);
    expect(res.address.startsWith("tnc1p")).toBe(true);
  });

  it("still accepts camelCase fields", async () => {
    const { device } = deviceWith([
      {
        status: "success",
        type: "pq",
        pubkey: ORACLE_PQ_PUBKEY_HEX,
        path: PQ_PATH,
        authType: 1,
        witnessScript: "51",
      } as DeviceResponse,
    ]);
    expect((await device.getAddress()).address).toBe(ORACLE_PQ_ADDRESS_TESTNET);
  });

  it("derives the strict pq1z… address when the device reports witness_version 2", async () => {
    const { device } = deviceWith([
      {
        status: "success",
        type: "pq",
        pubkey: ORACLE_PQ_PUBKEY_HEX,
        path: PQ_PATH,
        auth_type: 1,
        witness_script: "51",
        witness_version: 2,
      } as DeviceResponse,
    ]);
    const res = await device.getAddress();
    expect(res.address).toBe(ORACLE_PQ_V2_ADDRESS_TESTNET);
    expect(res.commitment).toBe(ORACLE_PQ_V2_COMMITMENT_HEX);
  });

  it("checks the tpq1z… address current firmware reports against its pubkey", async () => {
    // What NeuraiHW Protocol.cpp handleGetAddress sends in PQ mode since 0.2.8.
    const reply = {
      status: "success",
      type: "pq",
      address: ORACLE_PQ_V2_ADDRESS_TESTNET,
      pubkey: ORACLE_PQ_PUBKEY_HEX,
      path: PQ_PATH,
      auth_type: 1,
      witness_script: "51",
      witness_version: 2,
    } as DeviceResponse;
    const res = await deviceWith([reply]).device.getAddress();
    expect(res.address).toBe(ORACLE_PQ_V2_ADDRESS_TESTNET);
    expect(res.witnessVersion).toBe(2);

    // Without witness_version the version comes from the reported address.
    const { witness_version: _omit, ...noVersion } = reply as unknown as Record<string, unknown>;
    const inferred = await deviceWith([noVersion as DeviceResponse]).device.getAddress();
    expect(inferred.address).toBe(ORACLE_PQ_V2_ADDRESS_TESTNET);
    expect(inferred.commitment).toBe(ORACLE_PQ_V2_COMMITMENT_HEX);

    // An address of another family (or key) is refused.
    const wrong = deviceWith([{ ...reply, address: ORACLE_PQ_ADDRESS_TESTNET } as DeviceResponse]).device;
    await expect(wrong.getAddress()).rejects.toThrow(/its public key gives tpq1z/);
  });

  it("rejects an unknown auth type", async () => {
    const { device } = deviceWith([
      { status: "success", type: "pq", pubkey: ORACLE_PQ_PUBKEY_HEX, path: PQ_PATH, auth_type: 2 } as DeviceResponse,
    ]);
    await expect(device.getAddress()).rejects.toThrow(/auth type 2/);
  });

  it("re-encodes an address reported by pre-0.2.0 firmware", async () => {
    const { device } = deviceWith([
      {
        status: "success",
        type: "pq",
        address: ORACLE_PQ_ADDRESS_TESTNET_OLD,
        pubkey: ORACLE_PQ_PUBKEY_HEX,
        path: PQ_PATH,
      } as DeviceResponse,
    ]);
    expect((await device.getAddress()).address).toBe(ORACLE_PQ_ADDRESS_TESTNET);
  });
});

// NeuraiHW in ECDSA mode with the "abandon … about" seed on testnet
// (ESP32-testing test/hw/goldens.json, checked against neurai-key 5 `xna-test`).
const ECDSA_PATH = "m/84'/1'/0'/0/0";
const ECDSA_PUBKEY = "02e7ab2537b5d49e970309aae06e9e49f36ce1c9febbd44ec8e0d1cca0b4f9c319";
const ECDSA_ADDRESS = "tnq1r0c9zl485wv7wcfutxfyv8k2ltpfk5hdyp3s7g4chlphx8d2m6npqwxvjya";

describe("getAddress (ECDSA mode)", () => {
  it("checks the device's tnq1r… address against its pubkey and fills the commitment", async () => {
    // Exactly what NeuraiHW Protocol.cpp handleGetAddress sends in ECDSA mode.
    const { device } = deviceWith([
      { status: "success", type: "ecdsa", address: ECDSA_ADDRESS, pubkey: ECDSA_PUBKEY, path: ECDSA_PATH } as DeviceResponse,
    ]);
    const res = await device.getAddress();
    expect(res.type).toBe("ecdsa");
    expect(res.address).toBe(ECDSA_ADDRESS);
    expect(res.commitment).toMatch(/^[0-9a-f]{64}$/);
    expect(res.authDescriptor).toMatch(/^02[0-9a-f]{40}$/);
  });

  it("derives the address when the device sends only the pubkey, inferring the type from m/84'", async () => {
    const { device } = deviceWith([
      { status: "success", pubkey: ECDSA_PUBKEY, path: ECDSA_PATH } as DeviceResponse,
    ]);
    const res = await device.getAddress();
    expect(res.type).toBe("ecdsa");
    expect(res.address).toBe(ECDSA_ADDRESS);
  });

  it("rejects an address that does not belong to the reported pubkey", async () => {
    const { device } = deviceWith([
      {
        status: "success",
        type: "ecdsa",
        address: "tnq1rq5h3dh4nkqpz6pr3ug0vjz8ktadvgtfm2pzdn6t3qmh2n8h2k2ksn2m2a4",
        pubkey: ECDSA_PUBKEY,
        path: ECDSA_PATH,
      } as DeviceResponse,
    ]);
    await expect(device.getAddress()).rejects.toThrow(/its public key gives/);
  });
});

describe("getInfo", () => {
  it("re-encodes the tnq1p… address of pre-0.2.0 PQ firmware", async () => {
    const { device } = deviceWith([
      {
        status: "success",
        device: "NeuraiHW",
        version: "1.0.0",
        chip: "ESP32-S3",
        network: "NeuraiTest",
        key_type: "pq",
        coin_type: 1,
        master_fingerprint: "deadbeef",
        path: PQ_PATH,
        address: ORACLE_PQ_ADDRESS_TESTNET_OLD,
        pubkey: ORACLE_PQ_PUBKEY_HEX,
      },
    ]);
    const info = await device.getInfo();
    expect(info.address).toBe(ORACLE_PQ_ADDRESS_TESTNET);
    expect(device.info?.address).toBe(ORACLE_PQ_ADDRESS_TESTNET);
  });

  it("leaves legacy addresses untouched", async () => {
    const { device } = deviceWith([
      {
        status: "success",
        device: "NeuraiHW",
        version: "1.0.0",
        chip: "ESP32-S3",
        network: "NeuraiTest",
        key_type: "legacy",
        coin_type: 1,
        master_fingerprint: "deadbeef",
        path: "m/44'/1'/0'/0/0",
        address: "tRATqx227pog5df6cWrgP9gecLr41mEw7u",
        pubkey: "03c686edd6a7df742a8bf13daf7d992c39ecc38ad2e503c67dc5c9177dc66db991",
      },
    ]);
    expect((await device.getInfo()).address).toBe("tRATqx227pog5df6cWrgP9gecLr41mEw7u");
  });
});

describe("signPqRawTransaction", () => {
  it("refuses strict prevouts before contacting the device", async () => {
    const { device, sent } = deviceWith([]);
    await expect(
      device.signPqRawTransaction({
        txHex: "02000000000000000000",
        inputs: [{ index: 0, amount: 1, script_pub_key: "5320" + "11".repeat(32) }],
      })
    ).rejects.toThrow(/witness v3 output/);
    expect(sent).toHaveLength(0);
  });

  const V2_INPUT = { index: 0, amount: 1, script_pub_key: "5220" + ORACLE_PQ_V2_COMMITMENT_HEX };

  it("refuses strict PQ v2 prevouts when the firmware lacks sign_tx_pq_strict", async () => {
    const { device, sent } = deviceWith([
      { status: "success", capabilities: ["sign_tx", "depin_pq_v1"] } as DeviceResponse,
    ]);
    await expect(
      device.signPqRawTransaction({ txHex: "02000000000000000000", inputs: [V2_INPUT] })
    ).rejects.toThrow(/update the NeuraiHW firmware/);
    expect(sent.map((c) => c.action)).toEqual(["ping"]);
  });

  it("refuses them too when the firmware does not know ping", async () => {
    const { device, sent } = deviceWith([{ status: "error", message: "Unknown action" } as DeviceResponse]);
    await expect(
      device.signPqRawTransaction({ txHex: "02000000000000000000", inputs: [V2_INPUT] })
    ).rejects.toThrow(/update the NeuraiHW firmware/);
    expect(sent.map((c) => c.action)).toEqual(["ping"]);
  });

  it("sends strict PQ v2 and v1 prevouts to firmware with sign_tx_pq_strict", async () => {
    const v1Input = { index: 1, amount: 2, script_pub_key: "5120" + ORACLE_PQ_COMMITMENT_HEX };
    const { device, sent } = deviceWith([
      { status: "success", capabilities: ["sign_tx", "sign_tx_pq_strict"] } as DeviceResponse,
      { status: "error", message: "stop here" } as DeviceResponse,
    ]);
    await expect(
      device.signPqRawTransaction({ txHex: "02000000000000000000", inputs: [V2_INPUT, v1Input] })
    ).rejects.toThrow(/stop here/);
    expect(sent.map((c) => c.action)).toEqual(["ping", "sign_tx"]);
    expect((sent[1].inputs as { script_pub_key: string }[]).map((i) => i.script_pub_key)).toEqual([
      V2_INPUT.script_pub_key,
      v1Input.script_pub_key,
    ]);
  });

  it("does not ping for v1-only inputs", async () => {
    const { device, sent } = deviceWith([{ status: "error", message: "stop here" } as DeviceResponse]);
    await expect(
      device.signPqRawTransaction({
        txHex: "02000000000000000000",
        inputs: [{ index: 0, amount: 1, script_pub_key: "5120" + ORACLE_PQ_COMMITMENT_HEX }],
      })
    ).rejects.toThrow(/stop here/);
    expect(sent.map((c) => c.action)).toEqual(["sign_tx"]);
  });
});

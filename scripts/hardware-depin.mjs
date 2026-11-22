#!/usr/bin/env node
// DePIN RPC 6 check against a real NeuraiHW device and a live pool.
//
//   npm run build
//   node scripts/hardware-depin.mjs --port /dev/ttyACM1 \
//     --rpc https://rpc-testnet.neurai.org/rpc \
//     --token '&DEPINTESTING' --pool-root '&DEPINTESTING' --pool-key 02… [--member]
//
// Linux only (uses stty). Needs an unlocked device and one physical approval for
// the session. Without --member it checks bootstrap through the device, on-device
// signing and envelope opening, and that the pool refuses a non-member. With
// --member (the DePIN address holds a pool token and has revealed its key) it
// also sends a group message and reads it back. Prints no keys or session secrets.

import { execFileSync } from "node:child_process";
import { open } from "node:fs/promises";
import { parseArgs } from "node:util";
import * as sdk from "@neuraiproject/neurai-depin-msg";
import { NeuraiESP32, SerialProtocol, createDepinDeviceClient } from "../dist/index.js";

const { values: args } = parseArgs({
  options: {
    port: { type: "string" },
    rpc: { type: "string", default: "https://rpc-testnet.neurai.org/rpc" },
    token: { type: "string" },
    "pool-root": { type: "string" },
    "pool-key": { type: "string" },
    member: { type: "boolean", default: false },
  },
});
for (const name of ["port", "token", "pool-root", "pool-key"]) {
  if (!args[name]) throw new Error(`--${name} is required`);
}

/** IByteChannel over a Linux tty. */
class TtyChannel {
  constructor(path) {
    this.path = path;
    this.handle = null;
    this.listener = () => {};
    this.reading = false;
  }
  get isOpen() {
    return this.handle !== null;
  }
  onData(handler) {
    this.listener = handler;
  }
  async open() {
    execFileSync("stty", ["-F", this.path, "115200", "raw", "-echo", "-hupcl"]);
    this.handle = await open(this.path, "r+");
    this.reading = true;
    (async () => {
      const buffer = Buffer.alloc(4096);
      while (this.reading && this.handle) {
        try {
          const { bytesRead } = await this.handle.read(buffer, 0, buffer.length, null);
          if (bytesRead > 0) this.listener(Uint8Array.from(buffer.subarray(0, bytesRead)));
        } catch {
          break;
        }
      }
    })();
  }
  async write(data) {
    await this.handle.write(data);
  }
  async close() {
    this.reading = false;
    const handle = this.handle;
    this.handle = null;
    await handle?.close();
  }
}

const rpc = async (request) => {
  const response = await fetch(args.rpc, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(request),
  });
  return response.json();
};

let failures = 0;
const check = (ok, label, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"}: ${label}${detail ? ` (${detail})` : ""}`);
  if (!ok) failures += 1;
};

const device = new NeuraiESP32({ transport: new SerialProtocol(new TtyChannel(args.port)) });
await device.connect();
let client = null;
try {
  // `ping` answers even while locked; this gated, prompt-free call does not.
  await device.depinSessionStatus().catch((error) => {
    throw new Error(`${error.message}: configure and unlock the device first`);
  });
  const support = await device.getDepinSupport();
  check(true, "firmware advertises DePIN RPC 6 and format 3", `max ${support.maxDecryptBytes} bytes`);

  console.log("Approve the DePIN session on the device…");
  client = await createDepinDeviceClient({
    device,
    sdk,
    rpc,
    token: args.token,
    poolRoot: args["pool-root"],
    poolPubKey: args["pool-key"],
  });
  check(true, "bootstrap verified by the device", `pool ${client.pool.poolRoot}, height ${client.pool.info.membership_height}`);
  console.log(`DePIN address: ${client.identity.address}`);

  const { address, publicKey, genesis, network } = client.identity;
  const header = { network, expectedNetworkHash: genesis, token: args.token, senderAddress: address, messageType: "group" };
  const timestamp = Math.floor(Date.now() / 1000);
  const content = `hardware check ${timestamp}`;
  const preimage = await sdk.buildDepinPreimage({
    ...header,
    timestamp,
    senderPubKey: publicKey,
    recipientPubKeys: [{ address, publicKey }],
    message: content,
  });
  const signed = await device.depinSign({
    token: args.token,
    sender: address,
    timestamp,
    messageType: preimage.messageTypeByte,
    encryptedPayloadHex: preimage.encryptedPayloadHex,
  });
  const built = await sdk.assembleDepinMessage({ ...header, timestamp, encryptedPayloadHex: preimage.encryptedPayloadHex }, signed.signature);
  const verification = await sdk.verifyDepinReceivedMessage(await sdk.parseDepinMessage(built.hex, header), {
    ...header,
    senderPubKey: publicKey,
  });
  check(verification.signatureValid, "device signature verifies with the SDK");

  const messageHeader = { token: args.token, sender: address, timestamp, messageType: preimage.messageTypeByte };
  const opened = await device.depinDecryptPayload({ ...messageHeader, encryptedPayloadHex: preimage.encryptedPayloadHex });
  check(Buffer.from(opened.plaintext_b64, "base64").toString("utf8") === content, "device opens an SDK envelope");

  const refused = async (label, params) => {
    try {
      await device.depinDecryptPayload(params);
      check(false, label);
    } catch (error) {
      check(/not_for_us/.test(error.message), label, error.message);
    }
  };
  const tampered = preimage.encryptedPayloadHex.slice(0, -2) + (preimage.encryptedPayloadHex.endsWith("00") ? "01" : "00");
  await refused("tampered envelope refused", { ...messageHeader, encryptedPayloadHex: tampered });
  await refused("envelope with another header refused", {
    ...messageHeader,
    timestamp: timestamp + 1,
    encryptedPayloadHex: preimage.encryptedPayloadHex,
  });

  if (!args.member) {
    try {
      await client.receive();
      check(false, "pool refuses a non-member");
    } catch (error) {
      check(error.code === "POOL_ERROR", "pool refuses a non-member", error.message);
    }
  } else {
    const sent = await client.sendGroupMessage(content);
    check(/^[0-9a-f]{64}$/.test(sent.hash), "group message accepted by the pool", `${sent.recipientCount} recipients`);
    let cursor = null;
    let found = null;
    for (let i = 0; i < 50 && !found; i++) {
      const page = await client.receive({ cursor, limit: 2 });
      found = page.messages.find((m) => m.hash === sent.hash) ?? null;
      cursor = page.cursor;
      if (!page.hasMore) break;
    }
    check(found?.ok === true && found.content === content, "message read back and opened by the device");
  }
} finally {
  if (client) await client.end().catch(() => undefined);
  await device.disconnect();
}
console.log(failures ? `${failures} check(s) failed` : "All checks passed");
process.exit(failures ? 1 : 0);

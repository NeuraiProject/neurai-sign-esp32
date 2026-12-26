import { NeuraiESP32 } from "./NeuraiESP32.js";
import type { INeuraiTransport, DeviceResponse } from "./types.js";

// Same PSBT as the host-side uNeurai signing test (public testnet vector).
import { expect, it } from "vitest";
import { assertDeviceCanSignPSBT } from "./index.js";
export const spend = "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";
it("requires the Seldon firmware capability for a real v3 payout", () => {
  expect(() => assertDeviceCanSignPSBT(spend)).toThrow(/Seldon/);
  expect(() => assertDeviceCanSignPSBT(spend, ["seldon_v1_prevout"])).not.toThrow();
});

it("negotiates the capability before transmitting the PSBT", async () => {
  const calls: string[] = [];
  const send = async ({ action }: { action: string }) => {
    calls.push(action);
    return { status:"success", capabilities:["seldon_v1_prevout"], psbt:spend, signed_inputs:1 } as DeviceResponse;
  };
  const transport = {
    connected:true, async open(){}, async close(){}, sendCommand:send, sendCommandFinal:send, sendCommandHeartbeat:send
  } as INeuraiTransport;
  const device = new NeuraiESP32({ transport });
  await expect(device.signPsbt(spend)).rejects.toThrow(/Seldon/);
  expect(calls).toEqual([]);
  await device.ping();
  await device.signPsbt(spend);
  expect(calls).toEqual(["ping","sign_psbt"]);
  await device.disconnect();
  await device.connect();
  await expect(device.signPsbt(spend)).rejects.toThrow(/Seldon/);
  expect(calls).toEqual(["ping","sign_psbt"]);
});

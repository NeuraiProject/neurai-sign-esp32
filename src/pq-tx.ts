/**
 * Raw-transaction builder for the Post-Quantum (ML-DSA-44 / AuthScript) signing
 * path. PSBT cannot represent AuthScript inputs, so spending from PQ addresses
 * uses an unsigned raw transaction + per-input metadata sent to the device via
 * the `sign_tx` action. See docs/pq-protocol-design.md §4.
 *
 * The device's PQ wallet address is strict PQ witness v2 (`pq1z…` / `tpq1z…`,
 * scriptPubKey `5220<C>`) on firmware with the `sign_tx_pq_strict`
 * capability, which signs each input by its `script_pub_key`: v2 with the
 * strict sighash, generic AuthScript v1 (`nc1p…` / `tnc1p…`, `5120<C>`, the
 * address of the same key older firmware used) with the v1 one. Older
 * firmware signs every input as v1, so v2 inputs are refused for it; strict
 * ECDSA v3 (`nq1r…`) prevouts are never PQ inputs. Outputs may pay to any
 * address type.
 */

import { estimateFee, rawAmountForDevice, toRawAmount, type DecimalAmount } from "./amounts.js";
import { Buffer } from "buffer";
import * as bitcoin from "bitcoinjs-lib";
import { authScriptWitnessVersionOfScript, encodeDestinationScript } from "./pq-address.js";
import type { IPQUTXO, ITxOutput } from "./types.js";

/** Phase-1 payload limits (docs §4). */
export const MAX_PQ_INPUTS = 4;
export const MAX_OUTPUTS = 16;

/**
 * `ping` capability of firmware that signs strict PQ witness v2 inputs
 * (`pq1z…`) with the strict sighash, its PQ wallet address since 0.2.8.
 */
export const SIGN_TX_PQ_STRICT_CAPABILITY = "sign_tx_pq_strict";

const DEFAULT_FEE_RATE = 1024;
const TX_OVERHEAD = 10;
/** Worst-case vbytes for a PQ AuthScript input (auth type + ~2421B sig + ~1313B pubkey). */
const PQ_INPUT_VBYTES = 977;
const DUST_THRESHOLD = 546n;

/** One entry of the `sign_tx` request `inputs[]` array. */
export interface IPQSignInput {
  index: number;
  /** Exact JSON integer: safe number or integer text. */
  amount: number | string;
  script_pub_key: string;
}

export interface IBuildUnsignedPQTxOptions {
  utxos: IPQUTXO[];
  outputs: ITxOutput[];
  /** Change address (defaults to the device's own PQ address). */
  changeAddress: string;
  /** Fee rate in satoshis per byte (default: 1024). */
  feeRate?: DecimalAmount;
  /** Transaction version (default: 2). */
  version?: number;
}

export interface IUnsignedPQTx {
  /** Raw unsigned transaction hex (no scriptSigs, no witnesses). */
  rawTxHex: string;
  /** Per-input metadata for the `sign_tx` request. */
  inputs: IPQSignInput[];
}

/**
 * Throw if `sign_tx` cannot sign a prevout scriptPubKey: a strict ECDSA v3
 * program (OP_3) never, a strict PQ v2 one (OP_2) unless `strictPq` (firmware
 * with the `sign_tx_pq_strict` capability; older firmware signs every input as
 * v1, a signature the node refuses). Unknown or empty scripts pass (the device
 * checks what it can); the old check-free behaviour is kept for them.
 */
export function assertSignTxPrevoutScript(
  scriptPubKey: string | undefined,
  index: number,
  strictPq = false
): void {
  if (!scriptPubKey) return;
  const version = authScriptWitnessVersionOfScript(scriptPubKey);
  if (version === 3) {
    throw new Error(
      `Input #${index} spends a strict ECDSA witness v3 output (nq1r…); the NeuraiHW sign_tx flow signs PQ inputs only`
    );
  }
  if (version === 2 && !strictPq) {
    throw new Error(
      `Input #${index} spends a strict PQ witness v2 output (pq1z…), which this firmware signs as v1: update the NeuraiHW firmware`
    );
  }
}

function outputVbytes(script: Buffer): number {
  // value(8) + scriptLen varint(1 for <253) + script
  return 8 + 1 + script.length;
}

/**
 * Build an unsigned raw transaction spending PQ UTXOs, plus the per-input
 * metadata the device needs to sign it. Performs fee/change calculation.
 */
export function buildUnsignedPQTransaction(
  options: IBuildUnsignedPQTxOptions
): IUnsignedPQTx {
  const { utxos, outputs, changeAddress, feeRate = DEFAULT_FEE_RATE } = options;

  if (utxos.length === 0) throw new Error("No UTXOs provided");
  if (outputs.length === 0) throw new Error("No outputs provided");
  if (utxos.length > MAX_PQ_INPUTS) {
    throw new Error(
      `Too many PQ inputs (${utxos.length}); max ${MAX_PQ_INPUTS} in phase 1. Split the spend into multiple transactions.`
    );
  }
  if (outputs.length + 1 > MAX_OUTPUTS) {
    throw new Error(`Too many outputs (${outputs.length}); max ${MAX_OUTPUTS - 1} plus change in phase 1.`);
  }

  // The builder takes both PQ families; signPqRawTransaction checks the device can sign v2.
  utxos.forEach((utxo, index) => assertSignTxPrevoutScript(utxo.scriptPubKey, index, true));

  const tx = new bitcoin.Transaction();
  tx.version = options.version ?? 2;
  if (tx.version === 3) {
    throw new Error("Transaction version 3 (NIP-014 reference inputs) is not supported");
  }

  for (const utxo of utxos) {
    tx.addInput(Buffer.from(utxo.txid, "hex").reverse(), utxo.vout, 0xffffffff);
  }

  const outputScripts = outputs.map((o) => encodeDestinationScript(o.address));
  let outputsVbytes = 0;
  for (let i = 0; i < outputs.length; i += 1) {
    tx.addOutput(outputScripts[i], toRawAmount(outputs[i].value, "output.value"));
    outputsVbytes += outputVbytes(outputScripts[i]);
  }

  const inputAmounts = utxos.map(u => {
    toRawAmount(u.satoshis, "utxo.satoshis");
    // Asset quantities must never fund XNA outputs or fees. Their prevout value is zero.
    return toRawAmount(u.sighashAmount ?? u.satoshis, "prevout amount");
  });
  const totalInputValue = toRawAmount(inputAmounts.reduce((sum, value) => sum + value, 0n), "total inputs");
  const totalOutputValue = toRawAmount(outputs.reduce((sum, o) => sum + toRawAmount(o.value, "output.value"), 0n), "total outputs");

  const changeScript = encodeDestinationScript(changeAddress);
  const estimatedSize =
    TX_OVERHEAD +
    utxos.length * PQ_INPUT_VBYTES +
    outputsVbytes +
    outputVbytes(changeScript);
  const fee = estimateFee(estimatedSize, feeRate);
  const change = totalInputValue - totalOutputValue - fee;

  if (change < 0n) {
    throw new Error(
      `Insufficient funds: inputs=${totalInputValue}, outputs=${totalOutputValue}, fee=${fee}`
    );
  }

  if (change >= DUST_THRESHOLD) {
    tx.addOutput(changeScript, change);
  }

  const inputs: IPQSignInput[] = utxos.map((utxo, index) => ({
    index,
    amount: rawAmountForDevice(inputAmounts[index]),
    script_pub_key: utxo.scriptPubKey,
  }));

  return { rawTxHex: tx.toHex(), inputs };
}

/** The decoded AuthScript witness stack of a signed PQ input (v1 or strict v2). */
export interface IPQWitness {
  authType: number;
  /** ML-DSA-44 signature (hashType byte stripped). */
  signature: Buffer;
  /** The trailing sighash flag byte. */
  hashType: number;
  /** Raw ML-DSA-44 public key (1312 B, the 0x05 prefix stripped). */
  pubkey: Buffer;
  /** witnessScript bytes (phase 1: OP_TRUE). */
  witnessScript: Buffer;
}

/**
 * Extract and decode the AuthScript witness stack of a signed PQ input:
 *   [authType] [sig||hashType] [0x05||pubkey] [witnessScript]
 * (the same layout for generic v1 and strict PQ v2 inputs).
 */
export function extractPQWitness(
  signedTxHex: string,
  inputIndex = 0
): IPQWitness {
  const tx = bitcoin.Transaction.fromHex(signedTxHex);
  const w = tx.ins[inputIndex]?.witness;
  if (!w || w.length < 4) {
    throw new Error(`Input #${inputIndex} has no AuthScript witness`);
  }
  const sigWithType = Buffer.from(w[1]);
  const serPub = Buffer.from(w[2]);
  return {
    authType: w[0][0],
    signature: Buffer.from(sigWithType.subarray(0, sigWithType.length - 1)),
    hashType: sigWithType[sigWithType.length - 1],
    pubkey: Buffer.from(serPub.subarray(1)), // strip 0x05 prefix
    witnessScript: Buffer.from(w[3]),
  };
}

/**
 * Parse the fully-signed transaction the device returns and compute its id.
 * The device is authoritative over the signed bytes (WYSIWYS); the host parses
 * to validate and to surface the txid.
 */
export function parseSignedPQTransaction(signedTxHex: string): {
  txHex: string;
  txId: string;
} {
  const tx = bitcoin.Transaction.fromHex(signedTxHex);
  return { txHex: signedTxHex, txId: tx.getId() };
}

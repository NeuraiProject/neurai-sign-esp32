/**
 * A NeuraiHW device as a member of a DePIN pool in the PQ mode (RPC 7,
 * envelope format 4), for the flows of `@neuraiproject/neurai-depin-msg` 6.0.1
 * or later.
 *
 * In the PQ mode the host runs the pool transport: discovery, the encapsulation
 * to the pool's transport key, sealing, the pool signature check, recipient
 * lookup and content encryption all use public keys only. The device keeps the
 * identity's signing key and its receive/v1 ML-KEM-768 reception key and does
 * every operation that needs them. This module turns the device into the
 * identity object the SDK's PQ flows take:
 *
 * - `signMessage(text, info)` signs RPC 7 requests (`depin_pq_sign_request`)
 *   and format-4 messages (`depin_pq_sign_message`). The device rebuilds each
 *   preimage from structured fields; the text the SDK asked for is checked
 *   against what the device signed.
 * - `openPayload(payload, context, header)` opens a format-4 envelope on the
 *   device (`depin_pq_open`): neither the reception key nor any shared secret
 *   leaves it. Only this identity's entry crosses the serial line, so a read
 *   costs the same with 2 recipients or 50, and an envelope without an entry
 *   for it never reaches the device.
 *
 * ```ts
 * import * as sdk from "@neuraiproject/neurai-depin-msg";
 * const pool = await sdk.getDepinPoolInfo({ rpc, trust: { mode: "pinned", pin }, network: "test" });
 * const identity = await createDepinDevicePqIdentity({
 *   device, token: "&POOL/CHANNEL",
 *   poolRoot: pool.context.pool_root, poolAddress: pool.context.pool_address,
 * });
 * const { challenge } = await sdk.requestDepinChallenge({ rpc, context: pool.context, identity, token: identity.token });
 * const page = await sdk.receiveDepinMessages({ rpc, context: pool.context, identity, token: identity.token, challenge, network: "test" });
 * await identity.end();
 * ```
 */

import { Buffer } from "buffer";
import { crypto as bcrypto } from "bitcoinjs-lib";
import type { NeuraiESP32 } from "./NeuraiESP32.js";
import { DepinDeviceError } from "./depin-errors.js";
import type { DepinPqAddressType } from "./types.js";

/** Runs one device command at a time: the serial line pairs replies by order. */
export type DepinDeviceExclusive = <T>(task: () => Promise<T>) => Promise<T>;

export interface DepinDevicePqIdentityOptions {
  device: NeuraiESP32;
  /** Channel token: the pool root or one of its sections. */
  token: string;
  /** Pool root token, from the verified pool context. */
  poolRoot: string;
  /** Strict PQ address of the pool, from the verified pool context (its pin). */
  poolAddress: string;
  addressType?: DepinPqAddressType;
  /** Idle window of the device session in minutes (1–60, default 15). */
  ttlMinutes?: number;
  /**
   * Device operations per minute (default 100, at most 1000). Every request
   * signature and every envelope opened counts one.
   */
  ratePerMin?: number;
  /**
   * Serializes device commands with the rest of the app (for example its
   * device queue). Every device call of the identity runs inside it, so do not
   * call the identity while holding it. Default: a queue of this identity.
   */
  exclusive?: DepinDeviceExclusive;
}

/** The signed header of a received message, as neurai-depin-msg 6.0.1 passes it to `openPayload`. */
export interface DepinPqEnvelopeHeader {
  token: string;
  senderAddress: string;
  timestamp: number;
  /** 1 private, 2 group. */
  messageType: number;
}

/** What neurai-depin-msg hands to `signMessage`; only the fields the device uses are typed. */
export type DepinPqSigningInfo =
  | {
      kind: "rpc";
      protocol?: number;
      method: string;
      /** The RPC 7 request object, still without its signature. */
      request: object;
      requestHash?: string;
    }
  | {
      kind: "message";
      protocol?: number;
      format?: number;
      token: string;
      senderAddress: string;
      timestamp: number;
      messageType: number;
      digest?: string;
      /** Hex envelope; neurai-depin-msg 6.0.1 and later pass it. */
      encryptedPayload?: string;
    };

export interface DepinDevicePqIdentity {
  /** DePIN address of the session's family. */
  readonly address: string;
  readonly addressType: DepinPqAddressType;
  readonly network: "mainnet" | "test";
  /** Network genesis, display order. */
  readonly genesis: string;
  /** receive/v1 ML-KEM-768 encapsulation key, hex: what NKEM registers. */
  readonly kemPublicKey: string;
  /** SHA256(kemPublicKey), hex. */
  readonly kemKeyId: string;
  /** Recipient id of the address in format-4 envelopes, hex. */
  readonly destId: string;
  /** Set when the device's mnemonic has fewer than 24 words. */
  readonly receiveWarning: string | null;
  /** The channel and pool the device session is bound to. */
  readonly token: string;
  readonly poolRoot: string;
  readonly poolAddress: string;
  /** Base64 message signature of `address` over `text`, made by the device. */
  signMessage(text: string, info?: DepinPqSigningInfo): Promise<string>;
  /**
   * Plaintext of a format-4 envelope of the session channel, or null when it
   * has no entry for this identity. Throws `DEPIN_REPLY_DECRYPT` when it does
   * not authenticate; any other error means the device could not be asked.
   */
  openPayload(payload: Uint8Array, context: Uint8Array, header?: DepinPqEnvelopeHeader): Promise<Uint8Array | null>;
  /** End the device session. */
  end(): Promise<void>;
}

// Format-4 envelope (Neurai doc/depin-pq-mode.md §5):
//   envelope := 00 04 ‖ U8(suite = 02) ‖ commitment (32) ‖ var(payload) ‖ CompactSize(n) ‖ n × entry
//   entry    := var(dest_id) ‖ kem_ct (1088) ‖ wrap (60)
const KEM_CIPHERTEXT_BYTES = 1088;
const WRAP_BYTES = 60;

// Device answers that concern one message, not the device or the session: they
// fail that message and let the receive go on.
const MESSAGE_FAULTS = new Set([
  "not_authentic",
  "bad_payload",
  "bad_message_header",
  "bad_type",
  "missing_timestamp",
  "wrong_token",
]);

function bytesToHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function deviceErrorName(error: unknown): string | null {
  const message = (error as { message?: unknown })?.message;
  if (typeof message !== "string" || !message.startsWith("Device error: ")) return null;
  return message.slice("Device error: ".length);
}

function malformed(): DepinDeviceError {
  return new DepinDeviceError("DEPIN_REPLY_DECRYPT", "Malformed format-4 envelope");
}

function readCompactSize(d: Uint8Array, offset: number): [number, number] {
  if (offset >= d.length) throw malformed();
  const first = d[offset];
  if (first < 0xfd) return [first, offset + 1];
  const width = first === 0xfd ? 2 : first === 0xfe ? 4 : 8;
  if (offset + 1 + width > d.length) throw malformed();
  let value = 0;
  for (let i = width - 1; i >= 0; i--) value = value * 256 + d[offset + 1 + i];
  if (!Number.isSafeInteger(value)) throw malformed();
  return [value, offset + 1 + width];
}

/**
 * The envelope reduced to this identity's entry: still a valid format-4
 * envelope, which opens exactly like the whole one (the commitment and the
 * content bind the context, not the other entries). Null without an entry.
 */
export function depinPqOwnEntryEnvelope(envelope: Uint8Array, destId: Uint8Array): Uint8Array | null {
  if (envelope.length < 35 || envelope[0] !== 0x00 || envelope[1] !== 0x04 || envelope[2] !== 0x02) throw malformed();
  const [payloadLength, payloadStart] = readCompactSize(envelope, 35);
  const headEnd = payloadStart + payloadLength;
  if (headEnd > envelope.length) throw malformed();
  let [count, offset] = readCompactSize(envelope, headEnd);
  if (count === 0) throw malformed();
  let own: Uint8Array | null = null;
  for (; count > 0; count--) {
    const [idLength, idStart] = readCompactSize(envelope, offset);
    const end = idStart + idLength + KEM_CIPHERTEXT_BYTES + WRAP_BYTES;
    if (end > envelope.length) throw malformed();
    const id = envelope.subarray(idStart, idStart + idLength);
    if (!own && Buffer.from(id).equals(Buffer.from(destId))) own = envelope.subarray(offset, end);
    offset = end;
  }
  if (offset !== envelope.length) throw malformed();
  if (!own) return null;
  const out = new Uint8Array(headEnd + 1 + own.length);
  out.set(envelope.subarray(0, headEnd), 0);
  out[headEnd] = 1;
  out.set(own, headEnd + 1);
  return out;
}

/** JSON for the device: integers as numbers (a cursor may hold bigints). */
function plainRequest(value: unknown): unknown {
  if (typeof value === "bigint") {
    if (value > BigInt(Number.MAX_SAFE_INTEGER) || value < -BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new DepinDeviceError("INVALID_ARGUMENT", "The request holds an integer beyond 2^53");
    }
    return Number(value);
  }
  if (Array.isArray(value)) return value.map(plainRequest);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, plainRequest(v)]));
  }
  return value;
}

function ownQueue(): DepinDeviceExclusive {
  let queue: Promise<unknown> = Promise.resolve();
  return <T>(task: () => Promise<T>): Promise<T> => {
    const run = queue.then(task, task);
    queue = run.catch(() => undefined);
    return run;
  };
}

/**
 * Open a PQ-mode session on the device (one physical approval) and return the
 * identity. The session is bound to `token`, `poolRoot` and `poolAddress`: the
 * device signs nothing for another channel or pool. Ends the session again if
 * the reception key cannot be read.
 */
export async function createDepinDevicePqIdentity(
  options: DepinDevicePqIdentityOptions
): Promise<DepinDevicePqIdentity> {
  const { device, token, poolRoot, poolAddress } = options;
  if (typeof token !== "string" || !token || typeof poolRoot !== "string" || !poolRoot) {
    throw new DepinDeviceError("INVALID_ARGUMENT", "token and poolRoot are required");
  }
  const exclusive = options.exclusive ?? ownQueue();

  const session = await exclusive(() =>
    device.depinPqSessionBegin({
      token,
      poolRoot,
      poolAddress,
      addressType: options.addressType,
      ttlMinutes: options.ttlMinutes,
      ratePerMin: options.ratePerMin,
    })
  );

  try {
    const key = await exclusive(() => device.getDepinKemKey());
    if (key.address !== session.address || key.address_type !== session.address_type) {
      throw new DepinDeviceError("DEVICE_MISMATCH", "The reception key is not the one of the session identity");
    }
    if (bytesToHex(bcrypto.sha256(Buffer.from(key.kem_pubkey, "hex"))) !== key.kem_key_id) {
      throw new DepinDeviceError("DEVICE_PROTOCOL", "The reception key id does not match the key");
    }
    const address = session.address;
    const destId = Buffer.from(key.dest_id, "hex");

    const signMessage = async (text: string, info?: DepinPqSigningInfo): Promise<string> => {
      if (info?.kind === "rpc") {
        if (info.protocol !== 7) {
          throw new DepinDeviceError("INVALID_ARGUMENT", "The device signs RPC 7 requests only in a PQ-mode session");
        }
        const request = plainRequest(info.request) as Record<string, unknown>;
        const signed = await exclusive(() => device.depinPqSignRequest({ method: info.method, request }));
        if (text !== `DEPIN-RPC-REQUEST-v7|${signed.request_hash}`) {
          throw new DepinDeviceError("DEVICE_MISMATCH", "The device signed another request than the one built");
        }
        return signed.signature;
      }
      if (info?.kind === "message") {
        if (typeof info.encryptedPayload !== "string") {
          throw new DepinDeviceError(
            "INVALID_ARGUMENT",
            "Signing a format-4 message on the device needs its envelope: use @neuraiproject/neurai-depin-msg 6.0.1 or later"
          );
        }
        const signed = await exclusive(() =>
          device.depinPqSignMessage({
            token: info.token,
            sender: info.senderAddress,
            timestamp: info.timestamp,
            messageType: info.messageType,
            encryptedPayloadHex: info.encryptedPayload as string,
          })
        );
        const digest = bytesToHex(Buffer.from(signed.message_hash, "hex").reverse());
        if (text !== `DEPIN-MSG-v4|${digest}`) {
          throw new DepinDeviceError("DEVICE_MISMATCH", "The device signed another message than the one built");
        }
        return signed.signature;
      }
      throw new DepinDeviceError("INVALID_ARGUMENT", "The device signs only DePIN RPC 7 requests and format-4 messages");
    };

    const openPayload = async (
      payload: Uint8Array,
      _context: Uint8Array,
      header?: DepinPqEnvelopeHeader
    ): Promise<Uint8Array | null> => {
      if (!header) {
        throw new DepinDeviceError(
          "INVALID_ARGUMENT",
          "Opening on the device needs the message header: use @neuraiproject/neurai-depin-msg 6.0.1 or later"
        );
      }
      // The session opens its own channel only.
      if (header.token !== token) return null;
      const own = depinPqOwnEntryEnvelope(payload, destId);
      if (!own) return null;
      try {
        const opened = await exclusive(() =>
          device.depinPqOpen({
            token: header.token,
            sender: header.senderAddress,
            timestamp: header.timestamp,
            messageType: header.messageType,
            encryptedPayloadHex: bytesToHex(own),
          })
        );
        if (typeof opened.plaintext_b64 !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(opened.plaintext_b64)) {
          throw new DepinDeviceError("DEVICE_PROTOCOL", "The device returned malformed Base64");
        }
        return Uint8Array.from(Buffer.from(opened.plaintext_b64, "base64"));
      } catch (error) {
        const name = deviceErrorName(error);
        if (name === "not_for_us") return null;
        if (name !== null && MESSAGE_FAULTS.has(name)) {
          throw new DepinDeviceError("DEPIN_REPLY_DECRYPT", `The device did not open the message: ${name}`, { cause: error });
        }
        throw error;
      }
    };

    return Object.freeze({
      address,
      addressType: session.address_type,
      network: key.network === "xna" ? ("mainnet" as const) : ("test" as const),
      genesis: key.genesis,
      kemPublicKey: key.kem_pubkey,
      kemKeyId: key.kem_key_id,
      destId: key.dest_id,
      receiveWarning: key.warning ?? null,
      token,
      poolRoot,
      poolAddress,
      signMessage,
      openPayload,
      end: () => exclusive(() => device.depinSessionEnd()),
    });
  } catch (error) {
    await exclusive(() => device.depinSessionEnd()).catch(() => undefined);
    throw error;
  }
}

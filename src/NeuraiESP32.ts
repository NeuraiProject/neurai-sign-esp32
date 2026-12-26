/**
 * NeuraiESP32 — Main class for interacting with a NeuraiHW hardware wallet.
 *
 * Orchestrates:
 * - USB Serial connection via Web Serial API
 * - Device info, address, and BIP32 pubkey retrieval
 * - PSBT creation, signing, and finalization
 *
 * Usage:
 * ```ts
 * const device = new NeuraiESP32();
 * await device.connect();
 * const info = await device.getInfo();
 * const { address, pubkey } = await device.getAddress();
 * const result = await device.signTransaction({ utxos, outputs, changeAddress: address });
 * console.log(result.txHex); // ready to broadcast
 * await device.disconnect();
 * ```
 */

import { rawAmountForDevice, type RawAmount, type DecimalAmount } from "./amounts.js";
import { normalizeSigningDisplay } from "./display.js";
import { DEPIN_PQ_REQUIRED_CAPABILITIES, DEPIN_REQUIRED_CAPABILITIES, DepinDeviceError } from "./depin-errors.js";
import { SerialConnection } from "./serial.js";
import { Buffer } from "buffer";
import { assertDeviceCanSignPSBT, buildPSBT, finalizeSignedPSBT } from "./psbt.js";
import {
  authScriptWitnessVersionOfScript,
  DEFAULT_WITNESS_SCRIPT_HEX,
  decodeAddress,
  ecdsaAuthDescriptor,
  ecdsaCommitment,
  normalizeDeviceAuthScriptAddress,
  pqAuthDescriptor,
  pqCommitment,
  publicKeyToAddress,
} from "./pq-address.js";
import {
  assertSignTxPrevoutScript,
  buildUnsignedPQTransaction,
  parseSignedPQTransaction,
  SIGN_TX_PQ_STRICT_CAPABILITY,
} from "./pq-tx.js";
import type {
  DeviceResponse,
  DeviceState,
  IAddressResponse,
  IBip32PubkeyResponse,
  DepinAddressType,
  DepinPqAddressType,
  DepinDeviceRpcRequest,
  IDepinIdentityResponse,
  IDepinKemKeyResponse,
  IDepinKemRegisterResponse,
  IDepinMessageHeader,
  IDepinPlaintextResponse,
  IDepinPqSessionResponse,
  IDepinPqSignMessageResponse,
  IDepinPqSignRequestResponse,
  IDepinPrepareRpcResponse,
  IDepinSessionResponse,
  IDepinSessionStatusResponse,
  IDepinSignDigestResponse,
  IDepinSignResponse,
  IDeviceInfo,
  IErrorResponse,
  INeuraiTransport,
  IPingResponse,
  IPQUTXO,
  ISerialOptions,
  ISetupSeedOptions,
  ISetupSeedResponse,
  ISigningDisplayMetadata,
  ISignMessageResponse,
  ISignPsbtResponse,
  ISignResult,
  ISignTxResponse,
  IUTXO,
  ITxOutput,
  KeyType,
  Network,
  NetworkType,
} from "./types.js";

/** Witness version of a v1 / v2 AuthScript address, or undefined. */
function addressWitnessVersion(address: string | undefined): 1 | 2 | undefined {
  if (!address) return undefined;
  try {
    const decoded = decodeAddress(address);
    return decoded.type === "pq" && decoded.witnessVersion !== 3 ? decoded.witnessVersion : undefined;
  } catch {
    return undefined;
  }
}

export class NeuraiESP32 {
  private serial: INeuraiTransport;
  private deviceInfo: IDeviceInfo | null = null;
  private pingInfo: IPingResponse | null = null;
  // DePIN session capability key: cached from depinSessionBegin and attached to
  // every session-scoped command. Persist it across restarts with
  // get/setDepinSessionKey (OS keystore only, never plain prefs or logs).
  private depinSessionKey: string | null = null;
  // Family of that session (null: unknown, e.g. a restored key). A command that
  // carries the key is answered for the session's family, whatever family it
  // names, so the key only goes with a request for that same family.
  private depinSessionFamily: DepinPqAddressType | null = null;

  /**
   * @param options Pass `{ transport }` to drive the device over a custom
   * transport (e.g. React Native / Android USB). Without it, the default Web
   * Serial transport is used and `baudRate`/`filters` configure it.
   */
  constructor(options?: ISerialOptions) {
    this.serial = options?.transport ?? new SerialConnection(options);
  }

  static isSupported(): boolean {
    return SerialConnection.isSupported();
  }

  get connected(): boolean {
    return this.serial.connected;
  }

  get info(): IDeviceInfo | null {
    return this.deviceInfo;
  }

  async connect(): Promise<void> {
    this.pingInfo = null;
    await this.serial.open();
  }

  async disconnect(): Promise<void> {
    this.deviceInfo = null;
    this.pingInfo = null;
    await this.serial.close();
  }

  /**
   * Detect the device without prompting the owner. `ping` (alias `device_info`)
   * answers immediately, requires NO on-device confirmation and returns nothing
   * that identifies the wallet (no fingerprint, address, pubkey or network) — so
   * it is safe to poll. Use this to enumerate/handshake a NeuraiHW device; use
   * {@link getInfo} (behind on-device approval) for the actual wallet data.
   *
   * Throws on firmware too old to know `ping` (it replies `Unknown action`);
   * callers that must support such firmware can catch and fall back to `getInfo`.
   */
  async ping(): Promise<IPingResponse> {
    this.pingInfo = null;
    // `ping` replies instantly (no user approval), so a short timeout is enough.
    const response = await this.serial.sendCommand({ action: "ping" }, 5000);

    this.assertSuccess(response);
    this.pingInfo = response as IPingResponse;
    return this.pingInfo;
  }

  /**
   * Coarse device state: `ready` (keys derived, normal commands work),
   * `locked` (encrypted seed stored, PIN not entered yet — ask the user to
   * unlock on the device) or `unconfigured` (no seed stored — {@link setupSeed}
   * or the on-device wizard applies). Safe to poll; never prompts on the device.
   *
   * Current firmware answers `ping` in every state, so the state comes from a
   * second, gated command that never prompts: `depin_session_status` without a
   * key, which reveals nothing and changes nothing. Firmware that gated `ping`
   * itself is classified from the `ping` error. Firmware that does not know the
   * probe has already passed the gate when it answers `Unknown action`, so it is
   * `ready`.
   */
  async getDeviceState(): Promise<DeviceState> {
    const pong = await this.serial.sendCommand({ action: "ping" }, 5000);
    if (pong.status === "error") return this.gateState(pong as IErrorResponse);
    const probe = await this.serial.sendCommand({ action: "depin_session_status", session_key: "" }, 5000);
    if (probe.status !== "error") return "ready";
    if (/^unknown action$/i.test((probe as IErrorResponse).message ?? "")) return "ready";
    return this.gateState(probe as IErrorResponse);
  }

  private gateState(response: IErrorResponse): DeviceState {
    const message = (response.message ?? "").toLowerCase();
    if (message.includes("locked")) return "locked";
    if (message.includes("not configured")) return "unconfigured";
    throw new Error(`Device error: ${response.message}`);
  }

  /**
   * Provision an UNCONFIGURED device with a host-held mnemonic (`setup_seed`).
   *
   * The firmware only accepts this while **no encrypted seed is stored** (first
   * boot, dev-fallback mode, or after a wipe + reboot); on a configured device
   * it errors without prompting. The owner must physically approve a summary on
   * the device (word count + network + key type — the words are NEVER shown)
   * within 60 s, and then creates the PIN **on the device**: the PIN never
   * travels over USB. The seed transits the host and the USB link in plaintext
   * by design (this host generated it) — on-device entry remains the more
   * private path.
   *
   * Resolves with `{ state: "pin_required" }` once the owner approves. The
   * protocol has no push events, so detect completion by polling — see
   * {@link waitUntilReady}. If the owner cancels the PIN entry afterwards, the
   * device stays unconfigured and `setupSeed` can simply be called again.
   */
  async setupSeed(options: ISetupSeedOptions): Promise<ISetupSeedResponse> {
    // Client-side pre-checks for fast feedback; the device re-validates
    // everything (including the BIP39 checksum) authoritatively.
    const words = options.mnemonic.trim().split(/\s+/).filter(Boolean);
    if (words.length !== 12 && words.length !== 24) {
      throw new Error("Mnemonic must be 12 or 24 words");
    }
    if (options.keyType !== "legacy" && options.keyType !== "ecdsa" && options.keyType !== "pq") {
      throw new Error("Key type must be 'legacy', 'ecdsa' or 'pq'");
    }
    if (options.keyType === "pq" && options.network !== "testnet") {
      throw new Error("PQ key type requires testnet");
    }
    if (options.keyType === "ecdsa" && options.network !== "testnet") {
      throw new Error("ECDSA key type requires testnet");
    }

    // 60 s on-device approval window + margin.
    const response = await this.serial.sendCommand(
      {
        action: "setup_seed",
        mnemonic: words.join(" "),
        network: options.network,
        key_type: options.keyType,
      },
      70000
    );

    this.assertSuccess(response);
    return response as ISetupSeedResponse;
  }

  /**
   * Poll {@link getDeviceState} until the device reports `ready` — i.e. the
   * owner finished creating the PIN after {@link setupSeed} (or unlocked the
   * device) and the keys are derived. Resolves with the final state; throws on
   * timeout.
   */
  async waitUntilReady(options?: {
    /** Polling interval in ms (default 2000). */
    pollMs?: number;
    /** Give up after this long (default 300000 = 5 min). */
    timeoutMs?: number;
  }): Promise<DeviceState> {
    const pollMs = options?.pollMs ?? 2000;
    const timeoutMs = options?.timeoutMs ?? 300000;
    const start = Date.now();

    for (;;) {
      const state = await this.getDeviceState();
      if (state === "ready") return state;
      if (Date.now() - start > timeoutMs) {
        throw new Error(`Timed out waiting for device (last state: ${state})`);
      }
      await new Promise((resolve) => setTimeout(resolve, pollMs));
    }
  }

  /**
   * Read the device's wallet info (network, key_type, master fingerprint, address,
   * pubkey). As of the consent-model firmware this REQUIRES on-device approval and
   * the device waits up to 30 s for it, so the timeout must accommodate that wait —
   * do not use `getInfo` merely to detect the device; use {@link ping} for that.
   */
  async getInfo(): Promise<IDeviceInfo> {
    const response = await this.serial.sendCommand(
      { action: "info" },
      35000
    );

    this.assertSuccess(response);
    const info = response as IDeviceInfo;
    // Firmware built against uNeurai < 0.2.0 reports its AuthScript v1 address
    // as nq1p… / tnq1p…, which the node rejects; re-encode it as nc1p… /
    // tnc1p… (same scriptPubKey) so it can be used as a change address.
    if (typeof info.address === "string") {
      info.address = normalizeDeviceAuthScriptAddress(info.address);
    }
    this.deviceInfo = info;
    return this.deviceInfo;
  }

  /**
   * Retrieve the device's address (requires physical confirmation).
   *
   * The device exposes only the public key of its single address; this method
   * derives the corresponding Neurai address from that pubkey + the device mode
   * (legacy P2PKH, strict ECDSA witness v3 or PQ AuthScript) and fills it in,
   * so consumers always get a ready-to-use `address`. See
   * docs/pq-protocol-design.md §3.
   *
   * ECDSA mode: the address is the strict witness v3 form (`nq1r…` /
   * `tnq1r…`) of the m/84' key; `commitment` and `authDescriptor` are filled
   * in, and an address the device reports must match its pubkey.
   *
   * PQ mode: the firmware sends `auth_type` / `witness_script` (snake_case);
   * they are read into `authType` / `witnessScript` (camelCase is accepted
   * too). Current firmware reports `witness_version: 2`: the address is the
   * strict PQ v2 form (`pq1z…` / `tpq1z…`), the PQ wallet address of the
   * node. Firmware up to 0.2.7 reports no version and the generic AuthScript
   * v1 form (`nc1p…` / `tnc1p…`) of the same key. Without a reported version
   * it is taken from the reported address, and v1 otherwise. The address must
   * match the public key.
   */
  async getAddress(): Promise<IAddressResponse> {
    const response = await this.serial.sendCommand(
      { action: "get_address" },
      35000
    );

    this.assertSuccess(response);
    const res = response as IAddressResponse;

    const keyType: KeyType =
      res.type ??
      (res.path?.startsWith("m_pq")
        ? "pq"
        : res.path?.startsWith("m/84'")
          ? "ecdsa"
          : this.deviceInfo?.key_type ?? "legacy");
    const network = this.networkAxis(res.path);
    res.type = keyType;

    if (keyType === "pq") {
      const witnessScript =
        res.witnessScript ?? res.witness_script ?? DEFAULT_WITNESS_SCRIPT_HEX;
      const authType = res.authType ?? res.auth_type ?? 1;
      const reportedAddress = res.address ? normalizeDeviceAuthScriptAddress(res.address) : undefined;
      const reportedVersion =
        res.witnessVersion ?? res.witness_version ?? addressWitnessVersion(reportedAddress) ?? 1;
      if (authType !== 1) {
        throw new Error(`Unsupported PQ auth type ${authType} reported by the device`);
      }
      if (reportedVersion !== 1 && reportedVersion !== 2) {
        throw new Error(`Unsupported PQ witness version ${reportedVersion} reported by the device`);
      }
      const witnessVersion: 1 | 2 = reportedVersion;
      res.witnessScript = witnessScript;
      res.authType = authType;
      res.witnessVersion = witnessVersion;
      res.commitment = pqCommitment(res.pubkey, witnessScript, witnessVersion).toString("hex");
      res.authDescriptor = pqAuthDescriptor(res.pubkey).toString("hex");
      const derived = publicKeyToAddress(res.pubkey, { network, keyType, witnessScript, witnessVersion });
      if (reportedAddress && reportedAddress !== derived) {
        throw new Error(`The device reported ${reportedAddress}, but its public key gives ${derived}`);
      }
      res.address = derived;
    } else if (keyType === "ecdsa") {
      const derived = publicKeyToAddress(res.pubkey, { network, keyType });
      if (res.address && res.address !== derived) {
        throw new Error(`The device reported ${res.address}, but its public key gives ${derived}`);
      }
      res.address = derived;
      res.commitment = ecdsaCommitment(res.pubkey).toString("hex");
      res.authDescriptor = ecdsaAuthDescriptor(res.pubkey).toString("hex");
    } else {
      res.address =
        res.address || publicKeyToAddress(res.pubkey, { network, keyType });
    }

    return res;
  }

  async getBip32Pubkey(): Promise<IBip32PubkeyResponse> {
    const response = await this.serial.sendCommand(
      { action: "get_bip32_pubkey" },
      35000
    );

    this.assertSuccess(response);
    return response as IBip32PubkeyResponse;
  }

  async signMessage(message: string): Promise<ISignMessageResponse> {
    const response = await this.serial.sendCommand(
      { action: "sign_message", message },
      35000
    );

    this.assertSuccess(response);
    return response as ISignMessageResponse;
  }

  // ─── DePIN messaging (RPC 6, envelope format 3) ────────────────────────────
  // The device holds a dedicated DePIN identity (BIP44 account 100') and runs
  // the pool protocol itself: it signs RPC 6 requests, verifies the pinned
  // pool's replies and opens format-3 envelopes. These calls require the device
  // unlocked and firmware advertising the capabilities checked by
  // {@link getDepinSupport}. Every call except {@link getDepinIdentity} and
  // {@link depinSignDigest} also requires a session from
  // {@link depinSessionBegin}. For the complete flow use
  // `createDepinDeviceClient`.

  /**
   * Check that the firmware implements DePIN RPC 6 with format-3 envelopes and
   * return its decrypt limit. Uses the cached `ping` reply when available.
   * Throws {@link DepinDeviceError} `UNSUPPORTED_FIRMWARE` otherwise.
   */
  async getDepinSupport(): Promise<{ maxDecryptBytes: number }> {
    const ping = this.pingInfo ?? (await this.ping());
    const capabilities = ping.capabilities ?? [];
    const missing = DEPIN_REQUIRED_CAPABILITIES.filter((c) => !capabilities.includes(c));
    const maxDecryptBytes = ping.depin_max_decrypt_bytes;
    if (
      missing.length > 0 ||
      ping.depin_rpc_version !== 6 ||
      ping.depin_ecies_format !== 3 ||
      !Number.isSafeInteger(maxDecryptBytes) ||
      (maxDecryptBytes as number) <= 0
    ) {
      throw new DepinDeviceError(
        "UNSUPPORTED_FIRMWARE",
        "This firmware does not implement DePIN RPC 6 with format-3 envelopes" +
          (missing.length ? ` (missing ${missing.join(", ")})` : "")
      );
    }
    return { maxDecryptBytes: maxDecryptBytes as number };
  }

  /**
   * Open a DePIN session on a channel token pinned to one pool. Prompts the
   * owner for one physical approval showing the token, address family, pool
   * root and pool key. While active, the device signs and opens DePIN traffic
   * for that channel without per-message prompts, bounded by an idle timeout,
   * a hard cap and a per-minute rate limit.
   */
  async depinSessionBegin(options: {
    token: string;
    /** Compressed pool public key, 66 hex characters, from a trusted channel. */
    poolPubKey: string;
    /** Pool root token; `token` must be the root or one of its sections. */
    poolRoot: string;
    addressType?: DepinAddressType;
    /** Idle window in minutes (1–60, default 15). */
    ttlMinutes?: number;
    /** In-session operation cap per minute (default 100). */
    ratePerMin?: number;
  }): Promise<IDepinSessionResponse> {
    await this.getDepinSupport();
    if (!/^(02|03)[0-9a-f]{64}$/.test(options.poolPubKey)) {
      throw new DepinDeviceError("INVALID_ARGUMENT", "poolPubKey must be a compressed public key in lowercase hex");
    }
    const command: Record<string, unknown> = {
      action: "depin_session_begin",
      token: options.token,
      pool_pubkey: options.poolPubKey,
      pool_root: options.poolRoot,
      address_type: options.addressType ?? "legacy",
    };
    if (options.ttlMinutes !== undefined) command.ttl_minutes = options.ttlMinutes;
    if (options.ratePerMin !== undefined) command.rate_per_min = options.ratePerMin;

    // Waits on a physical approval (up to ~30 s).
    const response = await this.serial.sendCommand(command, 35000);
    this.assertSuccess(response);
    const session = response as IDepinSessionResponse;
    if (typeof session.session_key !== "string" || !/^[0-9a-f]{32}$/.test(session.session_key)) {
      throw new DepinDeviceError("UNSUPPORTED_FIRMWARE", "The device did not return a session capability key");
    }
    this.depinSessionKey = session.session_key;
    this.depinSessionFamily = session.address_type ?? (command.address_type as DepinAddressType);
    return session;
  }

  /** The capability key cached from the last {@link depinSessionBegin} (or null). */
  getDepinSessionKey(): string | null {
    return this.depinSessionKey;
  }

  /**
   * Restore a capability key saved from a previous run (e.g. from the OS
   * keystore). Pair with {@link depinSessionStatus} to confirm it is valid.
   * Pass the session's family too: without it the key goes with requests of
   * any family, and the device answers them all for the session's.
   */
  setDepinSessionKey(key: string | null, addressType?: DepinPqAddressType): void {
    this.depinSessionKey = key;
    this.depinSessionFamily = key ? (addressType ?? null) : null;
  }

  private depinSessionFields(): Record<string, unknown> {
    if (!this.depinSessionKey) {
      throw new DepinDeviceError("SESSION_REQUIRED", "Open a DePIN session with depinSessionBegin first");
    }
    return { session_key: this.depinSessionKey };
  }

  /**
   * The session key for a request of `addressType`: none when the session is
   * of another family. The device answers a request carrying the key for the
   * session's family, so a PQ wallet asking for `strict_pq` while a Legacy
   * session is open would get the Legacy identity back.
   */
  private depinSessionKeyFor(addressType?: DepinPqAddressType): string | null {
    if (!this.depinSessionKey) return null;
    if (addressType && this.depinSessionFamily && addressType !== this.depinSessionFamily) return null;
    return this.depinSessionKey;
  }

  /**
   * Read the device's DePIN identity: address, compressed public key, network
   * genesis and BIP44 path. Inside a session of the same family (or with no
   * family named) it returns the session's identity without prompting;
   * otherwise the owner approves the reveal of `addressType` on the device.
   */
  async getDepinIdentity(options?: { addressType?: DepinAddressType | DepinPqAddressType }): Promise<IDepinIdentityResponse> {
    const command: Record<string, unknown> = { action: "get_depin_identity" };
    const sessionKey = this.depinSessionKeyFor(options?.addressType);
    if (sessionKey) command.session_key = sessionKey;
    else command.address_type = options?.addressType ?? "legacy";
    const response = await this.serial.sendCommand(command, 35000);
    this.assertSuccess(response);
    return response as IDepinIdentityResponse;
  }

  /**
   * Ask the device to build and sign an RPC 6 request. Send the returned
   * `params` to the node as JSON-RPC with the returned `id`, then pass the
   * complete JSON-RPC response to {@link depinOpenReply}. The device keeps one
   * request in flight.
   */
  async depinPrepareRpc(request: DepinDeviceRpcRequest): Promise<IDepinPrepareRpcResponse> {
    const response = await this.serial.sendCommand(
      { action: "depin_prepare_rpc", request, ...this.depinSessionFields() },
      35000
    );
    this.assertSuccess(response);
    const prepared = response as IDepinPrepareRpcResponse;
    if (!/^[0-9a-f]{64}$/.test(prepared.id) || !Array.isArray(prepared.params)) {
      throw new DepinDeviceError("DEVICE_PROTOCOL", "The device returned a malformed prepared request");
    }
    return prepared;
  }

  /**
   * Verify and open the node's JSON-RPC response to the request prepared last.
   * The device checks the id, the pinned pool signature and the request hash
   * before returning the body.
   */
  async depinOpenReply(reply: unknown): Promise<IDepinPlaintextResponse> {
    const response = await this.serial.sendCommand(
      { action: "depin_open_reply", reply, ...this.depinSessionFields() },
      35000
    );
    this.assertSuccess(response);
    return response as IDepinPlaintextResponse;
  }

  /**
   * Sign a format-3 DePIN message. The host encrypts the content for the
   * recipients; the device rebuilds the digest, which binds its network genesis
   * and these header fields, and signs it. `sender` must be the session address
   * and `token` the session channel.
   */
  async depinSign(params: IDepinMessageHeader & { encryptedPayloadHex: string }): Promise<IDepinSignResponse> {
    const response = await this.serial.sendCommand(
      {
        action: "depin_sign",
        token: params.token,
        sender: params.sender,
        timestamp: params.timestamp,
        message_type: params.messageType,
        encrypted_payload_b64: await this.depinBinaryField(params.encryptedPayloadHex),
        ...this.depinSessionFields(),
      },
      35000
    );
    this.assertSuccess(response);
    return response as IDepinSignResponse;
  }

  /**
   * Open the format-3 envelope of a received message. The header fields must
   * be the ones the sender signed; the device derives the envelope context from
   * them. Fails with `not_for_us` when this identity is not a recipient or the
   * envelope does not authenticate.
   */
  async depinDecryptPayload(
    params: IDepinMessageHeader & { encryptedPayloadHex: string }
  ): Promise<IDepinPlaintextResponse> {
    const response = await this.serial.sendCommand(
      {
        action: "depin_decrypt_payload",
        token: params.token,
        sender: params.sender,
        timestamp: params.timestamp,
        message_type: params.messageType,
        encrypted_payload_b64: await this.depinBinaryField(params.encryptedPayloadHex),
        ...this.depinSessionFields(),
      },
      35000
    );
    this.assertSuccess(response);
    return response as IDepinPlaintextResponse;
  }

  /**
   * Open a complete serialized DePIN message addressed to this identity on the
   * session channel. The sender signature must be verified host-side.
   */
  async depinDecrypt(messageHex: string): Promise<IDepinPlaintextResponse> {
    const response = await this.serial.sendCommand(
      {
        action: "depin_decrypt",
        depin_message_b64: await this.depinBinaryField(messageHex),
        ...this.depinSessionFields(),
      },
      35000
    );
    this.assertSuccess(response);
    return response as IDepinPlaintextResponse;
  }

  /** Encode binary input as Base64 after checking the device's size limit. */
  private async depinBinaryField(hex: string): Promise<string> {
    const { maxDecryptBytes } = await this.getDepinSupport();
    if (typeof hex !== "string" || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-f]+$/.test(hex)) {
      throw new DepinDeviceError("INVALID_ARGUMENT", "DePIN binary input must be non-empty lowercase hex");
    }
    if (hex.length / 2 > maxDecryptBytes) {
      throw new DepinDeviceError(
        "INVALID_ARGUMENT",
        `DePIN input is ${hex.length / 2} bytes; this device accepts at most ${maxDecryptBytes}`
      );
    }
    return Buffer.from(hex, "hex").toString("base64");
  }

  /**
   * Sign a 32-byte digest with the DePIN key (account 100'). The device ALWAYS
   * asks for an explicit physical confirmation: this signature can move the
   * DePIN address's XNA. Used to spend from the DePIN address, notably the
   * pubkey-reveal transaction that lets other members encrypt to this identity.
   * The host builds the transaction, computes each input's legacy sighash and
   * assembles the P2PKH scriptSig from `signature` (append the sighash-type
   * byte) and `pubkey`. Not session-gated.
   */
  async depinSignDigest(digestHex: string): Promise<IDepinSignDigestResponse> {
    const response = await this.serial.sendCommand(
      { action: "depin_sign_digest", digest: digestHex },
      35000
    );
    this.assertSuccess(response);
    return response as IDepinSignDigestResponse;
  }

  /**
   * End the current DePIN session. Only the holder of the capability key can
   * end it; the key is forgotten locally after the device confirms.
   */
  async depinSessionEnd(): Promise<void> {
    if (!this.depinSessionKey) return;
    const response = await this.serial.sendCommand(
      { action: "depin_session_end", session_key: this.depinSessionKey },
      10000
    );
    this.assertSuccess(response);
    this.depinSessionKey = null;
    this.depinSessionFamily = null;
  }

  /**
   * Ask whether the cached (or restored) capability key still names a live
   * session. Clears the cached key when the session is gone.
   */
  async depinSessionStatus(): Promise<IDepinSessionStatusResponse> {
    const response = await this.serial.sendCommand(
      { action: "depin_session_status", session_key: this.depinSessionKey ?? "" },
      10000
    );
    this.assertSuccess(response);
    const status = response as IDepinSessionStatusResponse;
    if (!status.active) {
      this.depinSessionKey = null;
      this.depinSessionFamily = null;
    }
    return status;
  }

  // ─── DePIN PQ mode (RPC 7, envelope format 4) ──────────────────────────────
  // The device keeps the identity's signing key and its receive/v1 ML-KEM-768
  // reception key; the host runs the pool transport with neurai-depin-msg. For
  // the complete flow use `createDepinDevicePqIdentity`, which turns these calls
  // into an identity the SDK's PQ flows accept.

  /**
   * Check that the firmware implements the DePIN PQ mode (RPC 7, format 4,
   * ML-KEM-768) and return its decoded-input limit. Throws
   * {@link DepinDeviceError} `UNSUPPORTED_FIRMWARE` otherwise.
   */
  async getDepinPqSupport(): Promise<{ maxDecryptBytes: number }> {
    const ping = this.pingInfo ?? (await this.ping());
    const capabilities = ping.capabilities ?? [];
    const missing = DEPIN_PQ_REQUIRED_CAPABILITIES.filter((c) => !capabilities.includes(c));
    const maxDecryptBytes = ping.depin_max_decrypt_bytes;
    if (
      missing.length > 0 ||
      ping.depin_pq_rpc_version !== 7 ||
      ping.depin_pq_message_format !== 4 ||
      ping.depin_kem_suite !== "ML-KEM-768" ||
      !Number.isSafeInteger(maxDecryptBytes) ||
      (maxDecryptBytes as number) <= 0
    ) {
      throw new DepinDeviceError(
        "UNSUPPORTED_FIRMWARE",
        "This firmware does not implement the DePIN PQ mode (RPC 7, format 4, ML-KEM-768)" +
          (missing.length ? ` (missing ${missing.join(", ")})` : "")
      );
    }
    return { maxDecryptBytes: maxDecryptBytes as number };
  }

  /**
   * Open a DePIN session in the PQ mode on a channel token of a pool pinned by
   * its strict PQ address. Prompts the owner for one physical approval showing
   * the token, address family, pool root and pool address. While active, the
   * device signs requests and messages and opens envelopes of that channel
   * without per-operation prompts, bounded like a classic session.
   *
   * Deriving the reception key (and the ML-DSA key for `strict_pq`) takes a
   * few seconds before the prompt appears.
   */
  async depinPqSessionBegin(options: {
    token: string;
    /** Pool root token; `token` must be the root or one of its sections. */
    poolRoot: string;
    /** Strict PQ address of the pool (witness v2), from a trusted channel. */
    poolAddress: string;
    addressType?: DepinPqAddressType;
    /** Idle window in minutes (1–60, default 15). */
    ttlMinutes?: number;
    /** In-session operation cap per minute (default 100, at most 1000). */
    ratePerMin?: number;
  }): Promise<IDepinPqSessionResponse> {
    await this.getDepinPqSupport();
    if (typeof options.poolAddress !== "string" || !options.poolAddress) {
      throw new DepinDeviceError("INVALID_ARGUMENT", "poolAddress is required");
    }
    const command: Record<string, unknown> = {
      action: "depin_session_begin",
      mode: "pq",
      token: options.token,
      pool_root: options.poolRoot,
      pool_address: options.poolAddress,
      address_type: options.addressType ?? "legacy",
    };
    if (options.ttlMinutes !== undefined) command.ttl_minutes = options.ttlMinutes;
    if (options.ratePerMin !== undefined) command.rate_per_min = options.ratePerMin;

    // Key derivation, then a physical approval (up to ~30 s).
    const response = await this.serial.sendCommand(command, 60000);
    this.assertSuccess(response);
    const session = response as IDepinPqSessionResponse;
    if (typeof session.session_key !== "string" || !/^[0-9a-f]{32}$/.test(session.session_key)) {
      throw new DepinDeviceError("UNSUPPORTED_FIRMWARE", "The device did not return a session capability key");
    }
    if (session.mode !== "pq" || typeof session.address !== "string" || !session.address) {
      throw new DepinDeviceError("UNSUPPORTED_FIRMWARE", "The device did not open a PQ-mode session");
    }
    this.depinSessionKey = session.session_key;
    this.depinSessionFamily = session.address_type ?? (command.address_type as DepinPqAddressType);
    return session;
  }

  /**
   * Read the receive/v1 ML-KEM-768 reception key of the DePIN identity: what
   * its NKEM registration publishes and what senders encrypt to. Inside a
   * session of the same family (or with no family named) it answers for the
   * session's family without prompting; otherwise the owner approves the
   * reveal of `addressType` on the device.
   */
  async getDepinKemKey(options?: { addressType?: DepinPqAddressType }): Promise<IDepinKemKeyResponse> {
    const sessionKey = this.depinSessionKeyFor(options?.addressType);
    // The family applies when the device no longer knows the cached session.
    const command: Record<string, unknown> = {
      action: "get_depin_kem_key",
      address_type: options?.addressType ?? (sessionKey ? this.depinSessionFamily : null) ?? "legacy",
    };
    if (sessionKey) command.session_key = sessionKey;
    const response = await this.serial.sendCommand(command, 60000);
    this.assertSuccess(response);
    const key = response as IDepinKemKeyResponse;
    if (
      !/^[0-9a-f]{2368}$/.test(key.kem_pubkey) ||
      !/^[0-9a-f]{64}$/.test(key.kem_key_id) ||
      !/^[0-9a-f]{42}([0-9a-f]{24})?$/.test(key.dest_id) ||
      !/^[0-9a-f]{64}$/.test(key.genesis) ||
      typeof key.address !== "string" ||
      !key.address
    ) {
      throw new DepinDeviceError("DEVICE_PROTOCOL", "The device returned a malformed reception key");
    }
    return key;
  }

  /**
   * Sign an RPC 7 request. `request` is the inner object neurai-depin-msg
   * builds (`createDepinRpcRequestPQ`, still without a signature); the device
   * rebuilds the R7 preimage from it and signs only requests of its own
   * address, the session channel and the pinned pool. A `depinsubmitmsg`
   * request travels with its message as Base64 beside it, to fit the line.
   */
  async depinPqSignRequest(params: {
    method: string;
    request: Record<string, unknown>;
  }): Promise<IDepinPqSignRequestResponse> {
    const { method } = params;
    let request = params.request;
    const command: Record<string, unknown> = { action: "depin_pq_sign_request", method };
    if (method === "depinsubmitmsg") {
      const args = request.args as { message?: unknown } | undefined;
      if (typeof args?.message !== "string") {
        throw new DepinDeviceError("INVALID_ARGUMENT", "A depinsubmitmsg request carries its message in args.message");
      }
      command.message_b64 = await this.depinPqBinaryField(args.message);
      request = { ...request, args: {} };
    }
    command.request = request;
    const response = await this.serial.sendCommand({ ...command, ...this.depinSessionFields() }, 35000);
    this.assertSuccess(response);
    const signed = response as IDepinPqSignRequestResponse;
    if (typeof signed.signature !== "string" || !/^[0-9a-f]{64}$/.test(signed.request_hash)) {
      throw new DepinDeviceError("DEVICE_PROTOCOL", "The device returned a malformed request signature");
    }
    return signed;
  }

  /**
   * Sign a format-4 message. The host builds the envelope with public keys
   * only; the device checks it is well formed, derives the context and digest
   * from these header fields and signs for the session address and channel.
   */
  async depinPqSignMessage(
    params: IDepinMessageHeader & { encryptedPayloadHex: string }
  ): Promise<IDepinPqSignMessageResponse> {
    const response = await this.serial.sendCommand(
      {
        action: "depin_pq_sign_message",
        token: params.token,
        sender: params.sender,
        timestamp: params.timestamp,
        message_type: params.messageType,
        encrypted_payload_b64: await this.depinPqBinaryField(params.encryptedPayloadHex),
        ...this.depinSessionFields(),
      },
      35000
    );
    this.assertSuccess(response);
    const signed = response as IDepinPqSignMessageResponse;
    if (typeof signed.signature !== "string" || !/^[0-9a-f]{64}$/.test(signed.message_hash)) {
      throw new DepinDeviceError("DEVICE_PROTOCOL", "The device returned a malformed message signature");
    }
    return signed;
  }

  /**
   * Open a format-4 envelope of the session channel with the identity's
   * reception key. The header fields must be the ones the sender signed.
   * Fails with `not_for_us` without an entry for this identity and with
   * `not_authentic` when the envelope does not authenticate.
   */
  async depinPqOpen(
    params: IDepinMessageHeader & { encryptedPayloadHex: string }
  ): Promise<IDepinPlaintextResponse> {
    const response = await this.serial.sendCommand(
      {
        action: "depin_pq_open",
        token: params.token,
        sender: params.sender,
        timestamp: params.timestamp,
        message_type: params.messageType,
        encrypted_payload_b64: await this.depinPqBinaryField(params.encryptedPayloadHex),
        ...this.depinSessionFields(),
      },
      35000
    );
    this.assertSuccess(response);
    return response as IDepinPlaintextResponse;
  }

  /**
   * Sign the NKEM registration of the identity's reception key (Neurai
   * doc/depin-pq-mode.md §4.1). `txHex` is the unsigned transaction: one input
   * spending plain XNA of the identity's address, output 0 back to the same
   * address, output 1 the value-0 NKEM script of this device's key.
   * `prevTxHex` is the transaction that input spends. The device checks the
   * whole template and ALWAYS asks for a physical approval showing the fee.
   * Inside a live session of the same family (or with no family named) it uses
   * the session's family, otherwise `addressType`.
   */
  async depinKemRegister(params: {
    txHex: string;
    prevTxHex: string;
    addressType?: DepinPqAddressType;
  }): Promise<IDepinKemRegisterResponse> {
    const sessionKey = this.depinSessionKeyFor(params.addressType);
    // The family applies when the device no longer knows the cached session.
    const command: Record<string, unknown> = {
      action: "depin_kem_register",
      tx: params.txHex,
      prev_tx: params.prevTxHex,
      address_type: params.addressType ?? (sessionKey ? this.depinSessionFamily : null) ?? "legacy",
    };
    if (sessionKey) command.session_key = sessionKey;
    const response = await this.serial.sendCommand(command, 70000);
    this.assertSuccess(response);
    const signed = response as IDepinKemRegisterResponse;
    if (typeof signed.tx !== "string" || !/^[0-9a-f]{64}$/.test(signed.txid)) {
      throw new DepinDeviceError("DEVICE_PROTOCOL", "The device returned a malformed registration");
    }
    return signed;
  }

  /** Base64 of PQ-mode binary input, after checking the device's size limit. */
  private async depinPqBinaryField(hex: string): Promise<string> {
    const { maxDecryptBytes } = await this.getDepinPqSupport();
    if (typeof hex !== "string" || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-f]+$/.test(hex)) {
      throw new DepinDeviceError("INVALID_ARGUMENT", "DePIN binary input must be non-empty lowercase hex");
    }
    if (hex.length / 2 > maxDecryptBytes) {
      throw new DepinDeviceError(
        "TOO_LARGE",
        `DePIN input is ${hex.length / 2} bytes; this device accepts at most ${maxDecryptBytes}`
      );
    }
    return Buffer.from(hex, "hex").toString("base64");
  }

  /**
   * Sign a PSBT on the device. What its firmware cannot sign (version-3
   * transactions, version-3 previous transactions, covenant inputs) is
   * rejected here, before the device is involved: see `assertDeviceCanSignPSBT`.
   */
  async signPsbt(
    psbtBase64: string,
    display?: ISigningDisplayMetadata
  ): Promise<ISignPsbtResponse> {
    assertDeviceCanSignPSBT(psbtBase64, this.pingInfo?.capabilities);
    const response = await this.serial.sendCommandFinal(
      {
        action: "sign_psbt",
        psbt: psbtBase64,
        ...(display ? { display: normalizeSigningDisplay(display) } : {}),
      },
      120000
    );

    this.assertSuccess(response);
    return response as ISignPsbtResponse;
  }

  /**
   * Unified signing entry point. Routes by the device key type (legacy P2PKH
   * and strict ECDSA witness v3 via PSBT/`sign_psbt`, or PQ ML-DSA via a raw
   * transaction/`sign_tx`).
   * `keyType` can be forced; otherwise it is taken from `info().key_type`.
   * See docs/pq-protocol-design.md.
   */
  async signTransaction(options: {
    network?: NetworkType;
    keyType?: KeyType;
    utxos: (IUTXO | IPQUTXO)[];
    outputs: ITxOutput[];
    changeAddress?: string;
    pubkey?: string;
    masterFingerprint?: string;
    derivationPath?: string;
    feeRate?: DecimalAmount;
    display?: ISigningDisplayMetadata;
  }): Promise<ISignResult> {
    const keyType = options.keyType ?? this.deviceInfo?.key_type ?? "legacy";

    if (keyType === "pq") {
      return this.signPqTransaction({
        utxos: options.utxos as IPQUTXO[],
        outputs: options.outputs,
        changeAddress: options.changeAddress,
        feeRate: options.feeRate,
        display: options.display,
      });
    }

    const info = this.deviceInfo;

    const network =
      options.network ?? this.inferNetworkType(info);
    const pubkey =
      options.pubkey ?? info?.pubkey;
    const masterFingerprint =
      options.masterFingerprint ?? info?.master_fingerprint;
    const derivationPath =
      options.derivationPath ?? info?.path;
    const changeAddress = options.changeAddress ?? info?.address;

    if (!pubkey) {
      throw new Error(
        "pubkey required. Call getInfo() first or provide it explicitly."
      );
    }
    if (!masterFingerprint) {
      throw new Error(
        "masterFingerprint required. Call getInfo() first or provide it explicitly."
      );
    }
    if (!derivationPath) {
      throw new Error(
        "derivationPath required. Call getInfo() first or provide it explicitly."
      );
    }
    if (!changeAddress) {
      throw new Error(
        "changeAddress required. Call getInfo()/getAddress() first or provide it explicitly."
      );
    }

    const psbtBase64 = buildPSBT({
      network,
      utxos: options.utxos as IUTXO[],
      outputs: options.outputs,
      changeAddress,
      pubkey,
      masterFingerprint,
      derivationPath,
      feeRate: options.feeRate,
    });

    const signResponse = await this.signPsbt(psbtBase64, options.display);

    const { txHex, txId } = finalizeSignedPSBT(
      psbtBase64,
      signResponse.psbt,
      network
    );

    return {
      signedPsbtBase64: signResponse.psbt,
      txHex,
      txId,
      signedInputs: signResponse.signed_inputs,
    };
  }

  /**
   * Sign a transaction that spends from the device's PQ (AuthScript) address.
   *
   * Builds an unsigned raw transaction (PSBT cannot carry ML-DSA-44 /
   * AuthScript inputs), sends it with per-input metadata via the `sign_tx` action, and
   * returns the fully-signed transaction the device produces. The timeout window
   * resets on each `processing` heartbeat (ML-DSA signing is slow).
   * Change defaults to the device's own single address.
   */
  async signPqTransaction(options: {
    utxos: IPQUTXO[];
    outputs: ITxOutput[];
    changeAddress?: string;
    feeRate?: DecimalAmount;
    display?: ISigningDisplayMetadata;
  }): Promise<ISignResult> {
    const changeAddress = options.changeAddress ?? this.deviceInfo?.address;
    if (!changeAddress) {
      throw new Error(
        "changeAddress required. Call getAddress() first or provide it explicitly."
      );
    }

    const { rawTxHex, inputs } = buildUnsignedPQTransaction({
      utxos: options.utxos,
      outputs: options.outputs,
      changeAddress,
      feeRate: options.feeRate,
    });

    return this.signPqRawTransaction({
      txHex: rawTxHex,
      inputs,
      display: options.display,
    });
  }

  /**
   * Sign an already-built unsigned raw transaction via the `sign_tx` action.
   * Use this when the host has its own transaction builder (e.g. the wallet
   * already created the exact tx the user reviewed) and only needs the device's
   * PQ signatures. `inputs` carries per-input metadata: the input index, the
   * prevout `amount` (0 for asset-wrapped inputs) and optionally the prevout
   * `script_pub_key` for verification.
   *
   * Firmware with the `sign_tx_pq_strict` capability signs each input by its
   * `script_pub_key`: strict PQ v2 (`pq1z…`, the device's address) or generic
   * AuthScript v1 (`nc1p…`, the address of the same key on firmware up to
   * 0.2.7). Inputs without `script_pub_key` are signed for the device's own
   * address. Strict PQ v2 inputs are rejected before anything is sent when
   * the firmware lacks the capability (it would sign them as v1), strict ECDSA
   * v3 inputs always, and version-3 transactions too.
   */
  async signPqRawTransaction(options: {
    txHex: string;
    inputs: { index: number; amount: RawAmount; script_pub_key?: string }[];
    display?: ISigningDisplayMetadata;
  }): Promise<ISignResult> {
    const hasStrictPq = options.inputs.some(
      (input) => !!input.script_pub_key && authScriptWitnessVersionOfScript(input.script_pub_key) === 2
    );
    const strictPq = hasStrictPq && (await this.signsStrictPqInputs());
    options.inputs.forEach((input) => assertSignTxPrevoutScript(input.script_pub_key, input.index, strictPq));
    const txVersion = Buffer.from(options.txHex.slice(0, 8), "hex");
    if (txVersion.length === 4 && txVersion.readInt32LE(0) === 3) {
      throw new Error("Transaction version 3 (NIP-014 reference inputs) is not supported");
    }
    const response = await this.serial.sendCommandHeartbeat(
      {
        action: "sign_tx",
        tx: options.txHex,
        inputs: options.inputs.map(input => ({ ...input, amount: rawAmountForDevice(input.amount) })),
        ...(options.display ? { display: normalizeSigningDisplay(options.display) } : {}),
      },
      30000,
      600000
    );

    this.assertSuccess(response);
    const signed = response as ISignTxResponse;

    if (!signed.tx) {
      throw new Error("Device did not return a signed transaction");
    }

    const { txHex, txId } = parseSignedPQTransaction(signed.tx);

    return {
      txHex,
      txId,
      signedInputs: signed.signed_inputs,
    };
  }

  /**
   * Whether the firmware signs strict PQ witness v2 (`pq1z…`) inputs with the
   * strict sighash: it advertises {@link SIGN_TX_PQ_STRICT_CAPABILITY}.
   * Firmware up to 0.2.7 signs every PQ input as generic AuthScript v1, and
   * firmware too old to know `ping` gives `false`.
   */
  async signsStrictPqInputs(): Promise<boolean> {
    if (this.pingInfo?.capabilities?.includes(SIGN_TX_PQ_STRICT_CAPABILITY)) return true;
    try {
      const ping = await this.ping();
      return (ping.capabilities ?? []).includes(SIGN_TX_PQ_STRICT_CAPABILITY);
    } catch {
      return false;
    }
  }

  private assertSuccess(response: DeviceResponse): void {
    if (response.status === "error") {
      throw new Error(
        `Device error: ${(response as IErrorResponse).message}`
      );
    }
  }

  /**
   * NetworkType for the PSBT flow from the device info: "Neurai" → `xna`,
   * "NeuraiTest" → `xna-test` (Legacy P2PKH; neurai-key 5 calls them
   * `xna-legacy` / `xna-legacy-test`). A network name containing "legacy"
   * selects the coin-type-0 networks (`xna-legacy`, key-5 `xna-old-legacy`).
   */
  private inferNetworkType(info: IDeviceInfo | null): NetworkType {
    if (!info) {
      return "xna";
    }

    const name = (info.network ?? "").toLowerCase();
    const derivationPath = (info.path ?? "").trim();
    if (name.includes("legacy") && name.includes("test")) return "xna-legacy-test";
    if (name.includes("legacy")) return "xna-legacy";
    if (name.includes("test")) return "xna-test";
    if (info.coin_type === 1 || derivationPath.includes("/1'/")) return "xna-test";
    return "xna";
  }

  /**
   * Resolve the public `Network` axis (mainnet/testnet), preferring the device
   * info when present and otherwise inferring from a derivation path
   * (testnet coin type is 1, e.g. ".../1'/...").
   */
  private networkAxis(path?: string): Network {
    const info = this.deviceInfo;
    if (info?.network) {
      return info.network.toLowerCase().includes("test") ? "testnet" : "mainnet";
    }
    if (path && /\/1'\//.test(path)) return "testnet";
    return "mainnet";
  }
}

import type { RawAmount, DecimalAmount } from "./amounts.js";

/**
 * Types for neurai-sign-esp32
 */

// ─── UTXO ────────────────────────────────────────────────────────────────────

export interface IUTXO {
  /** Transaction ID */
  txid: string;
  /** Output index in the transaction */
  vout: number;
  /**
   * ScriptPubKey hex: P2PKH, or strict ECDSA witness v3 ("5320<commitment>",
   * `nq1r…`) for firmware built with uNeurai >= 0.2.0.
   */
  scriptPubKey: string;
  /** Value in satoshis */
  satoshis: RawAmount;
  /**
   * Full raw previous transaction hex (the PSBT `nonWitnessUtxo`). Any Neurai
   * version, version 3 included; it must hash to `txid`.
   */
  rawTxHex: string;
}

// ─── Transaction outputs ─────────────────────────────────────────────────────

export interface ITxOutput {
  /** Destination address */
  address: string;
  /** Value in satoshis */
  value: RawAmount;
}

// ─── PSBT build options ──────────────────────────────────────────────────────

export interface IBuildPSBTOptions {
  /** Network: 'xna' | 'xna-test' | 'xna-legacy' | 'xna-legacy-test' */
  network: NetworkType;
  /** UTXOs to spend */
  utxos: IUTXO[];
  /** Destination outputs (excluding change) */
  outputs: ITxOutput[];
  /** Change address (device address) */
  changeAddress: string;
  /** Compressed public key hex (from device) */
  pubkey: string;
  /** Master fingerprint hex (from device info) */
  masterFingerprint: string;
  /** BIP44 derivation path, e.g. "m/44'/1900'/0'/0/0" */
  derivationPath: string;
  /** Fee rate in satoshis per byte (default: 1024) */
  feeRate?: DecimalAmount;
}

export interface IPSBTInputMetadata {
  txid: string;
  vout: number;
  sequence?: number;
  /** Full raw previous transaction hex, any Neurai version; it must hash to `txid`. */
  rawTxHex: string;
  pubkey?: string;
  masterFingerprint?: string;
  derivationPath?: string;
  sighashType?: number;
  /**
   * Script behind the AuthScript commitment of the previous output (hex), e.g.
   * the partial-fill covenant an order cancellation spends. Neurai Connect
   * signers use it; the NeuraiHW firmware does not sign such inputs.
   */
  witnessScript?: string;
}

export interface IAssetTransferDisplayMetadata {
  kind: "asset_transfer";
  assetName: string;
  assetAmount: string;
  destinationAddress: string;
  destinationCount?: number;
  changeAddress?: string;
  changeCount?: number;
  inputAddresses?: string[];
  feeAmount?: string;
  baseCurrency?: string;
}

export type ISigningDisplayMetadata = IAssetTransferDisplayMetadata;

export interface IBuildPSBTFromRawOptions {
  network: NetworkType;
  rawUnsignedTransaction: string;
  inputs: IPSBTInputMetadata[];
  display?: ISigningDisplayMetadata;
}

export interface IBuildAssetTransferDisplayMetadataOptions {
  assetName: string;
  assetAmount: number | string;
  destinationAddress: string;
  destinationCount?: number;
  changeAddress?: string;
  changeCount?: number;
  inputAddresses?: string[];
  feeAmount?: number | string;
  baseCurrency?: string;
}

// ─── Device responses ────────────────────────────────────────────────────────

/**
 * Lightweight device handshake returned by `ping` / `device_info`. Safe to poll:
 * it requires NO on-device confirmation and returns nothing that identifies the
 * wallet (no fingerprint, address, pubkey or network). Use it to detect/enumerate
 * a NeuraiHW device; use {@link IDeviceInfo} (via `getInfo`, behind on-device
 * approval) for the actual wallet data.
 */
export interface IPingResponse {
  status: string;
  device: string;
  /** Protocol/app version (matches `info`'s `version`). */
  version: string;
  /** Firmware version (ping-only; not returned by `info`). */
  firmware_version: string;
  chip: string;
  /**
   * JSON protocol version. Present on firmware that negotiates capabilities;
   * absent on older firmware. Use it (and {@link capabilities}) to feature-detect
   * before calling optional command families like DePIN.
   */
  protocol_version?: number;
  /**
   * Capability tags the firmware advertises. DePIN messaging requires
   * `depin_identity`, `depin_session_key`, `depin_rpc_v6`, `depin_message_v3`
   * and `depin_bulk_decrypt_b64`.
   */
  capabilities?: string[];
  /** DePIN RPC protocol the firmware implements (6). */
  depin_rpc_version?: number;
  /** DePIN ECIES envelope format the firmware implements (3). */
  depin_ecies_format?: number;
  /** Maximum decoded bytes accepted by a DePIN decrypt or sign request. */
  depin_max_decrypt_bytes?: number;
  /** DePIN RPC protocol of the PQ mode (7), with capability `depin_pq_v1`. */
  depin_pq_rpc_version?: number;
  /** Envelope format of the PQ mode (4). */
  depin_pq_message_format?: number;
  /** Reception key suite of the PQ mode (`ML-KEM-768`). */
  depin_kem_suite?: string;
}

export interface IDeviceInfo {
  status: string;
  device: string;
  version: string;
  chip: string;
  network: string;
  /**
   * Key/signature scheme the device operates in. Devices/firmware predating PQ
   * support omit this field; the library then assumes `"legacy"`.
   */
  key_type?: KeyType;
  coin_type: number;
  master_fingerprint: string;
  path: string;
  address: string;
  pubkey: string;
}

export interface IAddressResponse {
  status: string;
  /** Address type: legacy P2PKH, strict ECDSA witness v3 or PQ AuthScript. */
  type?: KeyType;
  /**
   * Neurai address. In PQ mode the device returns only `pubkey`; the library
   * derives this address from the pubkey + mode and fills it in: strict PQ
   * v2 `pq1z…` / `tpq1z…` when the device reports witness version 2 (current
   * firmware), generic AuthScript v1 `nc1p…` / `tnc1p…` on firmware up to
   * 0.2.7. An address the device reports must match its pubkey.
   */
  address: string;
  /** Compressed secp256k1 pubkey (33B, legacy/ecdsa) or raw ML-DSA-44 pubkey (1312B, PQ), hex. */
  pubkey: string;
  path: string;
  // ── PQ-only (present when type === "pq") ──
  /**
   * AuthScript auth type (1 = PQ). Normalized by the library from the
   * firmware's snake_case `auth_type` (default 1).
   */
  authType?: number;
  /**
   * witnessScript hex (phase 1: "51" = OP_TRUE). Normalized by the library
   * from the firmware's snake_case `witness_script` (default "51").
   */
  witnessScript?: string;
  /**
   * Witness version of the PQ address: 1 (generic AuthScript, the only one
   * current firmware uses) or 2 (strict PQ). Normalized from `witness_version`.
   */
  witnessVersion?: 1 | 2;
  /** 32-byte AuthScript commitment (hex), derived by the library (PQ and ECDSA). */
  commitment?: string;
  /** auth_descriptor (hex), derived by the library (PQ and ECDSA). */
  authDescriptor?: string;
  // ── Raw firmware field names (the NeuraiHW JSON protocol uses snake_case) ──
  /** As sent by the firmware; read into {@link authType}. */
  auth_type?: number;
  /** As sent by the firmware; read into {@link witnessScript}. */
  witness_script?: string;
  /** Optional (future firmware); read into {@link witnessVersion}. */
  witness_version?: number;
}

/**
 * A UTXO locked to the device's PQ (AuthScript) address. No derivation path is
 * needed: it belongs to the device's single address (see docs §2).
 */
export interface IPQUTXO {
  txid: string;
  vout: number;
  /** Prevout value in satoshis. */
  satoshis: RawAmount;
  /**
   * Prevout scriptPubKey hex, optionally asset-wrapped: strict PQ v2
   * "5220<commitment>" (the device's `pq1z…` / `tpq1z…` address; needs
   * firmware with the `sign_tx_pq_strict` capability) or generic AuthScript
   * v1 "5120<commitment>" (its `nc1p…` / `tnc1p…` address up to firmware
   * 0.2.7). Strict ECDSA v3 prevouts ("5320…") are rejected.
   */
  scriptPubKey: string;
  type: "pq";
  /** Actual XNA prevout value used for funding and sighash (use 0 for asset-wrapped outputs). */
  sighashAmount?: RawAmount;
}

export interface IBip32PubkeyResponse {
  status: string;
  bip32_pubkey: string;
  master_fingerprint: string;
  path: string;
}

export interface ISignPsbtResponse {
  status: string;
  psbt: string;
  signed_inputs: number;
}

export interface ISignMessageResponse {
  status: string;
  /** Base64-encoded recoverable signature (65 bytes) */
  signature: string;
  /** Address that signed the message */
  address: string;
  /** The original message that was signed */
  message: string;
}

// ─── Host-initiated device provisioning (setup_seed) ─────────────────────────

/**
 * Options for {@link NeuraiESP32.setupSeed}: provision an UNCONFIGURED device
 * with a host-held mnemonic. The firmware only accepts the command while no
 * encrypted seed is stored; the owner must physically approve on the device
 * (a summary is shown — never the words) and then creates the PIN ON the
 * device. The PIN never travels over USB.
 */
export interface ISetupSeedOptions {
  /** 12 or 24 BIP39 words, space-separated. Validated again on-device. */
  mnemonic: string;
  /** Chain network. REQUIRED by the firmware (no defaults). */
  network: Network;
  /** Key scheme. REQUIRED by the firmware. `ecdsa` and `pq` are testnet-only. */
  keyType: KeyType;
}

/**
 * Successful `setup_seed` reply: the owner approved on the device and is now
 * creating the PIN there. Poll {@link NeuraiESP32.getDeviceState} (or use
 * {@link NeuraiESP32.waitUntilReady}) to detect completion — the protocol has
 * no push events.
 */
export interface ISetupSeedResponse {
  status: string;
  /** Always `"pin_required"`: the owner must finish the PIN on the device. */
  state: "pin_required";
}

/**
 * Coarse device state derived from the `ping` gate errors:
 * - `ready`        — keys derived; normal commands work.
 * - `locked`       — an encrypted seed is stored but the PIN has not been
 *                    entered yet (ask the user to unlock on the device).
 * - `unconfigured` — no seed stored; `setup_seed` (or the on-device wizard)
 *                    is the way forward.
 */
export type DeviceState = "ready" | "locked" | "unconfigured";

// ─── DePIN messaging (RPC 6, envelope format 3) ──────────────────────────────
// The device holds a dedicated DePIN identity (BIP44 account 100'). Firmware
// advertising `depin_rpc_v6` and `depin_message_v3` runs the pool protocol
// itself: it signs RPC 6 requests, verifies the pinned pool's signed replies
// and opens format-3 envelopes. The host only transports JSON-RPC and performs
// public-key encryption. Every operation except identity reveal and
// `depin_sign_digest` requires a session opened by `depin_session_begin`.

/** Address family the DePIN identity uses. */
export type DepinAddressType = "legacy" | "strict_ecdsa";

export interface IDepinSessionResponse {
  status: string;
  session: boolean;
  /** Channel token the session is scoped to. */
  token: string;
  /**
   * Per-session capability key (hex), returned once. Every session-scoped
   * operation must echo it back; the library caches and attaches it. Treat it
   * as a secret: store it in the OS keystore, never in plain prefs or logs.
   */
  session_key: string;
  /** Idle expiry in seconds. */
  expires_in_s: number;
  /** Hard cap in seconds regardless of activity. */
  max_session_s: number;
  /** In-session operation cap per minute. */
  rate_per_min: number;
  protocol_version: number;
  /** Family of the session's identity (firmware with the PQ mode). */
  address_type?: DepinPqAddressType;
}

/** Reply to `depin_session_status`. */
export type IDepinSessionStatusResponse =
  | { status: string; active: false; token?: never; expires_in_s?: never }
  | { status: string; active: true; token: string; expires_in_s: number };

export interface IDepinIdentityResponse {
  status: string;
  /** DePIN address of the requested family (Legacy P2PKH, strict ECDSA v3 or, in the PQ mode, strict PQ v2). */
  address: string;
  /** Genesis hash of the device network, display order, lowercase hex. */
  genesis: string;
  /** Compressed secp256k1 public key (33 bytes), hex; for `strict_pq` the ML-DSA-44 key (1312 bytes). */
  pubkey: string;
  /** Derivation path of the DePIN identity key (`m/44'…`, `m/84'…` or `m_pq/…`). */
  path: string;
  /** Family of the identity (firmware with the PQ mode). */
  address_type?: string;
  /** `"xna"` (mainnet) or `"xna-test"` (testnet). */
  network: string;
  protocol_version: number;
}

/**
 * Input for `depin_prepare_rpc`. The device generates the request id, binds the
 * authenticated pool context and signs. `depinsubmitmsg` carries a message
 * already signed by this device; the device verifies it and wraps it for the
 * pinned pool key.
 */
export type DepinDeviceRpcRequest =
  | { method: "depingetmsginfo"; timestamp_ms: number }
  | { method: "depinchallenge"; timestamp_ms: number }
  | { method: "depingetancestorrecipients"; timestamp_ms: number; limit: number }
  | {
      method: "depinreceiveseq";
      timestamp_ms: number;
      challenge: string;
      limit: number;
      from_timestamp: number;
      cursor?: IDepinSequenceCursor;
    }
  | { method: "depinsubmitmsg"; timestamp_ms: number; message_hex: string };

/** Cursor of a `depinreceiveseq` stream, exactly as the pool returned it. */
export interface IDepinSequenceCursor {
  version: number;
  stream_id: string;
  after_seq: number;
  scope: string;
  address: string;
  from_timestamp: number;
}

export interface IDepinPrepareRpcResponse {
  status: string;
  /** JSON-RPC id the host must use for this call; the reply must echo it. */
  id: string;
  /** Signed JSON-RPC params array for the method. */
  params: unknown[];
}

/** Device reply carrying decrypted bytes (opened pool reply or message). */
export interface IDepinPlaintextResponse {
  status: string;
  /** Base64-encoded plaintext. */
  plaintext_b64: string;
  /** Total session operations performed so far. */
  op_count: number;
}

/** Header fields that bind a format-3 message envelope. */
export interface IDepinMessageHeader {
  token: string;
  /** Sender address exactly as serialized in the message. */
  sender: string;
  /** Unix seconds. */
  timestamp: number;
  /** 1 = private, 2 = group. */
  messageType: number;
}

export interface IDepinSignResponse {
  status: string;
  /** DER signature over the format-3 message digest, hex. */
  signature: string;
  op_count: number;
}

export interface IDepinSignDigestResponse {
  status: string;
  /** DER signature over the digest (no sighash-type byte; append it host-side). */
  signature: string;
  /** Compressed secp256k1 DePIN public key (33 bytes), hex — for the scriptSig. */
  pubkey: string;
}

// ─── DePIN PQ mode (RPC 7, envelope format 4) ───────────────────────────────
// Firmware advertising `depin_pq_v1` keeps the identity's signing key and its
// receive/v1 ML-KEM-768 reception key. It signs RPC 7 requests and format-4
// messages, opens format-4 envelopes and signs the NKEM registration. The host
// runs the transport (encapsulation to the pool, sealing, the pool signature
// check) with neurai-depin-msg 6.0.1 or later.

/** Address family of a PQ-mode identity. `strict_pq` exists on testnet only. */
export type DepinPqAddressType = "legacy" | "strict_ecdsa" | "strict_pq";

export interface IDepinPqSessionResponse extends IDepinSessionResponse {
  mode: "pq";
  /** DePIN address of the session's family. */
  address: string;
  address_type: DepinPqAddressType;
}

/** Reply to `get_depin_kem_key`: the receive/v1 reception key of the identity. */
export interface IDepinKemKeyResponse {
  status: string;
  address: string;
  address_type: DepinPqAddressType;
  suite: "ML-KEM-768";
  /** ML-KEM-768 encapsulation key (1184 bytes), hex. */
  kem_pubkey: string;
  /** SHA256(kem_pubkey), hex. */
  kem_key_id: string;
  /** Recipient id of the address in format-4 envelopes, hex. */
  dest_id: string;
  /** Genesis hash of the device network, display order. */
  genesis: string;
  /** `"xna"` (mainnet) or `"xna-test"` (testnet). */
  network: string;
  mnemonic_words: number;
  /** Present with fewer than 24 mnemonic words. */
  warning?: string;
}

export interface IDepinPqSignRequestResponse {
  status: string;
  /** Base64 message signature over "DEPIN-RPC-REQUEST-v7|" ‖ request_hash. */
  signature: string;
  /** Hex SHA256 of the R7 preimage the device rebuilt. */
  request_hash: string;
  op_count: number;
}

export interface IDepinPqSignMessageResponse {
  status: string;
  /** Base64 message signature over "DEPIN-MSG-v4|" ‖ hex(digest). */
  signature: string;
  /** Message hash as the node displays it: hex(reverse(digest)). */
  message_hash: string;
  op_count: number;
}

/** Reply to `depin_kem_register`: the signed NKEM registration. */
export interface IDepinKemRegisterResponse {
  status: string;
  tx: string;
  txid: string;
}

export interface IErrorResponse {
  status: "error";
  message: string;
}

export interface IProcessingResponse {
  status: "processing";
  stage: string;
}

export type DeviceResponse =
  | IPingResponse
  | IDeviceInfo
  | IAddressResponse
  | IBip32PubkeyResponse
  | ISignPsbtResponse
  | ISignTxResponse
  | ISignMessageResponse
  | ISetupSeedResponse
  | IDepinSessionResponse
  | IDepinSessionStatusResponse
  | IDepinIdentityResponse
  | IDepinPrepareRpcResponse
  | IDepinPlaintextResponse
  | IDepinSignResponse
  | IDepinSignDigestResponse
  | IDepinPqSessionResponse
  | IDepinKemKeyResponse
  | IDepinPqSignRequestResponse
  | IDepinPqSignMessageResponse
  | IDepinKemRegisterResponse
  | IErrorResponse
  | IProcessingResponse;

// ─── Transport abstraction ───────────────────────────────────────────────────

/**
 * Message-level transport consumed by {@link NeuraiESP32}. This is the only
 * surface the device class depends on, so any platform (Web Serial, React
 * Native USB, a test double…) can drive a NeuraiHW device by implementing it.
 *
 * The default implementation, `SerialConnection`, speaks the NeuraiHW JSON
 * protocol over the Web Serial API. `SerialProtocol` provides the same logic on
 * top of a byte-level {@link IByteChannel}, so most platforms only need to
 * implement the much smaller `IByteChannel`.
 */
export interface INeuraiTransport {
  /** True while the underlying connection is open and writable. */
  readonly connected: boolean;
  /** Open the connection (may prompt the user to pick a port/device). */
  open(): Promise<void>;
  /** Close the connection and release resources. */
  close(): Promise<void>;
  /** Send a command and resolve with the first response. */
  sendCommand(command: Record<string, unknown>, timeoutMs?: number): Promise<DeviceResponse>;
  /** Like {@link sendCommand}, but skips `processing` heartbeats until a final response. */
  sendCommandFinal(command: Record<string, unknown>, timeoutMs?: number): Promise<DeviceResponse>;
  /** Like {@link sendCommandFinal}, but resets the timeout window on every heartbeat. */
  sendCommandHeartbeat(
    command: Record<string, unknown>,
    perResponseTimeoutMs?: number,
    maxTotalMs?: number
  ): Promise<DeviceResponse>;
}

/**
 * Byte-level, platform-specific channel to the device. Implement this to add a
 * new transport (e.g. an Android USB-serial native module): everything above it
 * — the chunked-write firmware workaround, line buffering, JSON parsing, the
 * response queue and timeouts — is handled by {@link SerialProtocol} and shared
 * across platforms.
 *
 * Implementations MUST deliver inbound bytes verbatim to the handler registered
 * via {@link onData}; they MUST NOT assume message boundaries (the protocol
 * layer reassembles newline-terminated JSON lines itself).
 */
export interface IByteChannel {
  /** True while the channel is open. */
  readonly isOpen: boolean;
  /**
   * Register the handler that receives inbound byte chunks. Called once, before
   * {@link open}. Chunks may split or coalesce device messages arbitrarily.
   */
  onData(handler: (chunk: Uint8Array) => void): void;
  /** Open the channel (may prompt the user). */
  open(): Promise<void>;
  /** Write a chunk of bytes to the device. */
  write(data: Uint8Array): Promise<void>;
  /** Close the channel and release resources. */
  close(): Promise<void>;
}

// ─── Serial connection options ───────────────────────────────────────────────

/** Portable subset of the Web Serial API filter used by this package. */
export interface ISerialPortFilter {
  usbVendorId?: number;
  usbProductId?: number;
}

export interface ISerialOptions {
  /** Baud rate (default: 115200) */
  baudRate?: number;
  /** USB vendor/product filters for port selection */
  filters?: ISerialPortFilter[];
  /**
   * Pre-built transport to drive the device. When provided, it is used as-is
   * and `baudRate`/`filters` are ignored (those configure the default Web Serial
   * transport). Use this to run the library outside the browser — e.g. over an
   * Android USB-serial channel in React Native. See `IByteChannel` /
   * `SerialProtocol`.
   */
  transport?: INeuraiTransport;
}

// ─── Network type ────────────────────────────────────────────────────────────

/**
 * Public API model: two orthogonal axes.
 * - `Network`  — the chain network (mainnet / testnet).
 * - `KeyType`  — the key/signature scheme the device operates in
 *   (`legacy` = secp256k1 P2PKH at m/44', `ecdsa` = secp256k1 strict
 *   AuthScript witness v3 `nq1r…` / `tnq1r…` at m/84', `pq` = ML-DSA-44
 *   AuthScript). `ecdsa` and `pq` are testnet-only.
 *
 * The device declares both via `info` (`network` + `key_type`); the library
 * routes accordingly. See docs/pq-protocol-design.md.
 */
export type Network = "mainnet" | "testnet";
export type KeyType = "legacy" | "ecdsa" | "pq";

/**
 * Internal resolved identifier used to pick bitcoinjs-lib params / HRP / coin
 * type. Not part of the primary public surface — prefer (Network, KeyType).
 * `xna-legacy` / `xna-legacy-test` are the legacy coin-type-0 networks kept for
 * backward compatibility and are unrelated to `KeyType: "legacy"`.
 *
 * These names predate `@neuraiproject/neurai-key` 5 and keep their meaning;
 * some collide with key-5 names that mean something else:
 *
 * | here              | meaning here                   | same thing in neurai-key 5 |
 * |-------------------|--------------------------------|----------------------------|
 * | `xna`             | Legacy P2PKH, m/44'/1900'      | `xna-legacy`               |
 * | `xna-test`        | Legacy P2PKH, m/44'/1'         | `xna-legacy-test`          |
 * | `xna-legacy`      | Legacy P2PKH, m/44'/0'         | `xna-old-legacy`           |
 * | `xna-pq`          | ML-DSA-44 key (pq1z / nc1p)    | `xna-pq`, `xna-authscript` |
 * | `xna-pq-test`     | ML-DSA-44 key (tpq1z / tnc1p)  | `xna-pq-test`, `xna-authscript-test` |
 *
 * (key-5 `xna` is strict ECDSA v3.) The PQ address is strict PQ witness v2
 * (`pq1z…`); firmware up to 0.2.7 used the generic AuthScript v1 address
 * (`nc1p…`) of the same key. Use `fromNeuraiKeyNetwork()` to translate a
 * key-5 name.
 */
export type NetworkType =
  | "xna"
  | "xna-test"
  | "xna-legacy"
  | "xna-legacy-test"
  | "xna-pq"
  | "xna-pq-test";

// ─── Sign result (after finalization) ────────────────────────────────────────

export interface ISignResult {
  /** Signed PSBT in base64 (legacy/ECDSA flow only; absent for the PQ flow). */
  signedPsbtBase64?: string;
  /** Finalized raw transaction hex, ready to broadcast */
  txHex: string;
  /** Transaction ID */
  txId: string;
  /** Number of inputs signed by the device */
  signedInputs: number;
}

// ─── sign_tx (PQ) device response ────────────────────────────────────────────

export interface ISignTxResponse {
  status: string;
  /** Fully-signed raw transaction hex, ready to broadcast. */
  tx: string;
  /** Transaction id (hex). */
  txid?: string;
  /** Number of inputs signed by the device. */
  signed_inputs: number;
}

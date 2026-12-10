/** Capabilities a NeuraiHW firmware must advertise for DePIN messaging. */
export const DEPIN_REQUIRED_CAPABILITIES = [
  "depin_identity",
  "depin_session_key",
  "depin_rpc_v6",
  "depin_message_v3",
  "depin_bulk_decrypt_b64",
] as const;

/** Capabilities a NeuraiHW firmware must advertise for the DePIN PQ mode. */
export const DEPIN_PQ_REQUIRED_CAPABILITIES = ["depin_identity", "depin_session_key", "depin_pq_v1"] as const;

export type DepinDeviceErrorCode =
  /** The firmware does not implement DePIN RPC 6 with format-3 envelopes. */
  | "UNSUPPORTED_FIRMWARE"
  /**
   * The pool runs another mode: a PQ pool (RPC 7, envelope format 4) answers
   * RPC 6 with `unsupported_protocol`: use `createDepinDevicePqIdentity`.
   */
  | "UNSUPPORTED_POOL_MODE"
  /** No session capability key is cached; call depinSessionBegin first. */
  | "SESSION_REQUIRED"
  /** The caller passed an invalid value. */
  | "INVALID_ARGUMENT"
  /** The device returned a reply that does not follow the contract. */
  | "DEVICE_PROTOCOL"
  /** The device produced output that does not match what the host expected. */
  | "DEVICE_MISMATCH"
  /** The pool or node returned an error or an inconsistent reply. */
  | "POOL_ERROR"
  /** A request or reply does not fit the device's serial line. */
  | "TOO_LARGE"
  /**
   * The device found its entry in a format-4 envelope but the envelope did not
   * authenticate. The code is the one neurai-depin-msg uses for a message that
   * fails to open, so the SDK fails that message instead of the whole receive.
   */
  | "DEPIN_REPLY_DECRYPT";

export class DepinDeviceError extends Error {
  readonly code: DepinDeviceErrorCode;
  constructor(code: DepinDeviceErrorCode, message: string, options?: { cause?: unknown }) {
    super(message);
    this.name = "DepinDeviceError";
    this.code = code;
    if (options?.cause !== undefined) (this as { cause?: unknown }).cause = options.cause;
  }
}

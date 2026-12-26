# neurai-sign-esp32

Create and sign Neurai (XNA) and asset transactions via ESP32 hardware wallet.

This library handles the full PSBT workflow against an ESP32 hardware wallet:
build an unsigned PSBT, send it over USB Serial for signing, receive
the signed PSBT back, finalize it, and extract the raw transaction hex
ready for broadcast.

Uses [bitcoinjs-lib](https://www.npmjs.com/package/bitcoinjs-lib) v7 for
PSBT construction and the Web Serial API for device communication.

It also supports **Post-Quantum (ML-DSA-44 / AuthScript) addresses**: sending to
them and spending from the device's PQ address (strict PQ witness v2,
`pq1z…`/`tpq1z…`; `nc1p…`/`tnc1p…` up to firmware 0.2.7). The library
auto-detects the device mode from `info` and routes accordingly — see
[Post-Quantum support](#post-quantum-pq--ml-dsa-44-support). Outputs can pay to
every Neurai address type — see [Address types](#address-types).

> **0.7.0 follows the new Neurai address types** (node Neurai-DePIN,
> `@neuraiproject/neurai-key` 5): the device's PQ address is now encoded as
> `nc1p…`/`tnc1p…` (it used to be `nq1p…`/`tnq1p…`, which the node rejects) and
> `nq1…`/`tnq1…` now means strict ECDSA witness v3. See
> [Upgrading to 0.7.0](#upgrading-to-070).

> **0.13.0: the device's PQ address is strict PQ witness v2** (`pq1z…` /
> `tpq1z…`), the PQ wallet address of the node and of neurai-key `xna-pq`.
> Firmware up to 0.2.7 used the generic AuthScript v1 address of the same key
> (`tnc1p…`), a contract-style address. See
> [Upgrading to 0.13.0](#upgrading-to-0130).

##

EXPERIMENTAL.

This library supports:
- XNA transfers
- Asset transfers
- BIP32 account discovery via `get_bip32_pubkey`
- Message signing (prove address ownership)
- **Post-Quantum addresses (ML-DSA-44 / AuthScript)** — send to and spend from `pq1z…`/`tpq1z…` (and the `nc1p…`/`tnc1p…` address of firmware up to 0.2.7)
- Sending to every Neurai address type: Legacy P2PKH, `nc1p…`, `pq1z…`, `nq1r…`
- Strict ECDSA witness v3 (`nq1r…`) inputs through `sign_psbt` (firmware built with uNeurai >= 0.2.0)
- Devices in ECDSA mode (`key_type: "ecdsa"`, testnet): HD wallet at `m/84'` with `tnq1r…` addresses

Asset transfers use the same PSBT signing flow as XNA transfers. The transaction
outputs are still signed from the raw unsigned transaction, while optional
display metadata can be provided to the device so the firmware can show the
asset name, transferred amount, destination address, and fee more clearly.

## Reset testnet

Before supplying UTXOs or PSBT inputs to this signing library, the host
application must verify `getblockhash(0)` against
`000000c710413a4265a996d30c86043aedef6a563900f1bc43fea61d5b2dc77d`.
The device does not query the chain. Discard UTXOs and PSBTs assembled from
the previous testnet. All three AuthScript address families activate on the
reset testnet at block 10; outputs included earlier have no AuthScript spend
protection.

## Install

```
npm i @neuraiproject/neurai-sign-esp32
```

For browser-specific consumption you can also import the explicit browser entry:

```javascript
import { NeuraiESP32 } from "@neuraiproject/neurai-sign-esp32/browser";
```

For classic HTML pages without ESM imports, load the global bundle:

```html
<script src="./dist/NeuraiSignESP32.global.js"></script>
<script>
  const device = new window.NeuraiSignESP32.NeuraiESP32();
  // The IIFE exposes the DePIN client too:
  // window.NeuraiSignESP32.createDepinDeviceClient({ device, sdk, rpc, ... })
</script>
```

## How to use

### Full transaction flow

```javascript
import { NeuraiESP32 } from "@neuraiproject/neurai-sign-esp32";

const device = new NeuraiESP32();

// Connect — opens the browser port selection dialog
await device.connect();

// Get device info (no physical confirmation needed)
const info = await device.getInfo();
console.log(info.network);           // "Neurai"
console.log(info.master_fingerprint); // "a1b2c3d4"

// Get address and public key (user must press Confirm on device)
const { address, pubkey, path } = await device.getAddress();
console.log(address); // "Nxxx..."

// Build, sign and finalize in one call
// Each UTXO must include rawTxHex (full previous tx hex from getrawtransaction)
const result = await device.signTransaction({
  utxos: [
    {
      txid: "abcd1234....",
      vout: 0,
      scriptPubKey: "76a914...88ac",
      satoshis: 500000000,
      rawTxHex: "0200000001...",
    },
  ],
  outputs: [
    { address: "Nxxx...", value: 100000000 },
  ],
  changeAddress: address,
});

console.log(result.txHex);       // raw tx hex, broadcast with sendrawtransaction
console.log(result.txId);        // transaction id
console.log(result.signedInputs); // number of inputs signed by the device

await device.disconnect();
```

### Step by step (manual PSBT)

If you want to build the PSBT yourself:

```javascript
import { NeuraiESP32, buildPSBT, finalizePSBT } from "@neuraiproject/neurai-sign-esp32";

const device = new NeuraiESP32();
await device.connect();

const info = await device.getInfo();
const { address, pubkey, path } = await device.getAddress();

// 1. Build unsigned PSBT
const psbtBase64 = buildPSBT({
  network: "xna",
  utxos: [
    {
      txid: "abcd1234....",
      vout: 0,
      scriptPubKey: "76a914...88ac",
      satoshis: 500000000,
      rawTxHex: "0200000001...",
    },
  ],
  outputs: [{ address: "Nxxx...", value: 100000000 }],
  changeAddress: address,
  pubkey: pubkey,
  masterFingerprint: info.master_fingerprint,
  derivationPath: path,
  feeRate: 1024,
});

// 2. Send to device for signing (user confirms with physical button)
const signed = await device.signPsbt(psbtBase64);

// 3. Finalize and extract raw transaction
const { txHex, txId } = finalizePSBT(signed.psbt, "xna");
console.log(txHex); // ready for sendrawtransaction

await device.disconnect();
```

### Asset transfer display metadata

When signing an asset transfer, you can attach optional display metadata to
the `sign_psbt` request. This does not affect the signature itself. It only
helps the ESP32 firmware render a better transaction review screen.

```javascript
import {
  NeuraiESP32,
  buildAssetTransferDisplayMetadata,
} from "@neuraiproject/neurai-sign-esp32";

const device = new NeuraiESP32();
await device.connect();

const display = buildAssetTransferDisplayMetadata({
  assetName: "MY_ASSET",
  assetAmount: 1,
  destinationAddress: "Nxxx...",
  destinationCount: 1,
  changeAddress: "Nchange...",
  changeCount: 1,
  inputAddresses: ["Ninput1...", "Ninput2..."],
  feeAmount: 0.01234567,
  baseCurrency: "XNA",
});

const signed = await device.signPsbt(psbtBase64, display);
```

This metadata is especially useful for asset transfers because a standard PSBT
does not expose high-level fields such as `assetName` or `assetAmount` in a
simple, display-ready form.

### Sign a message (prove address ownership)

```javascript
const device = new NeuraiESP32();
await device.connect();

// User must press Confirm on device
const result = await device.signMessage("Hello, I own this address");
console.log(result.signature); // base64-encoded recoverable signature
console.log(result.address);   // address that signed the message
console.log(result.message);   // the original message
```

The signature uses the standard Bitcoin message signing format with the
`"Neurai Signed Message:\n"` prefix. It is compatible with
`NeuraiMessage.verify()` from the Neurai addon.

### Get BIP32 extended public key

```javascript
// Request the account xpub (user must press Confirm on device)
const bip32 = await device.getBip32Pubkey();
console.log(bip32.bip32_pubkey);       // "xpub6..."
console.log(bip32.master_fingerprint); // "a1b2c3d4"
console.log(bip32.path);              // "m/44'/1900'/0'"
```

### DePIN messaging (RPC 6, envelope format 3)

The device holds a dedicated DePIN identity on BIP44 account `100'`
(`m/44'/<coin>'/100'/0/0`), separate from the funds account, and runs the
pool protocol itself. It signs every RPC 6 request, verifies the pinned pool's
signed replies and opens format-3 envelopes with its DePIN key. The host
transports JSON-RPC and performs public-key work with
[`@neuraiproject/neurai-depin-msg`](https://www.npmjs.com/package/@neuraiproject/neurai-depin-msg) 5 or 6:
recipient checks, content encryption and sender-signature verification. The
private key never leaves the chip.

It requires NeuraiHW firmware built with NeuraiDepinMsg 2.0.0 that advertises
`depin_rpc_v6`, `depin_message_v3`, `depin_bulk_decrypt_b64`,
`depin_ecies_format: 3` and `depin_rpc_version: 6` in `ping`. Anything else is
refused with `DepinDeviceError` code `UNSUPPORTED_FIRMWARE` before a DePIN
command is sent.

This client works with pools in the **classic mode** (`-depinmode=classic`,
the node default). A pool in the **PQ mode** (`-depinmode=pq`: RPC 7, envelope
format 4, ML-KEM-768 reception keys) answers RPC 6 with `unsupported_protocol`;
the client stops with `DepinDeviceError` code `UNSUPPORTED_POOL_MODE` and never
switches protocol on that unsigned answer. For those pools see
[DePIN messaging in the PQ mode](#depin-messaging-in-the-pq-mode-rpc-7-envelope-format-4).

```ts
import * as sdk from "@neuraiproject/neurai-depin-msg";
import { NeuraiESP32, createDepinDeviceClient } from "@neuraiproject/neurai-sign-esp32";

// The node or proxy endpoint. Return the parsed JSON body without unwrapping
// `result`: a JSON-RPC envelope and the proxy's `{ result }` both work.
const rpc = async (request) => {
  const response = await fetch("https://rpc-testnet.neurai.org/rpc", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(request),
  });
  return response.json();
};

const device = new NeuraiESP32();
await device.connect();

// One physical approval on the device: channel, address family, pool root and pool key.
const client = await createDepinDeviceClient({
  device,
  sdk,
  rpc,
  token: "&POOL/CHANNEL",
  poolRoot: "&POOL",
  poolPubKey: "02…", // 66 hex characters, from a trusted channel
});

await client.sendGroupMessage("Hello everyone!");
await client.sendPrivateMessage("t…", "Hello privately!");

let cursor = null; // persist page.cursor to resume the stream
const page = await client.receive({ cursor, limit: 2 });
for (const message of page.messages) {
  if (message.ok) console.log(message.sender, message.content);
}
cursor = page.cursor;

await client.end();
```

What the client checks:

- **Bootstrap.** `depingetmsginfo` goes through the device, which checks the
  pool signature against the pinned key. The client then requires protocol 6,
  format 3, the pinned pool root and key, and the device's network genesis.
- **Sending.** The recipient directory is checked with the SDK (each key
  against its address, the sender included, the pool's recipient limit). The
  SDK encrypts the content; the device rebuilds the format-3 digest, which binds
  its genesis, the token, the sender, the timestamp and the type, and signs it.
  The client verifies that signature before the device wraps the message for
  the pool. The pool must acknowledge the same message hash.
- **Receiving.** Each row's sender signature is verified with the SDK before the
  device is asked to open it. A row that fails is returned with `ok: false` and
  a `reason`, and counted in `page.rejected`. The cursor must stay on the same
  stream and never go back, and admission sequences must increase.

Keep pages small (the default is 2 rows): every reply crosses the 48 KiB serial
line, and the client refuses a reply that does not fit with code `TOO_LARGE`.

#### Device calls

`createDepinDeviceClient` is built on these `NeuraiESP32` methods, which can be
used directly:

| Method | Device command | Notes |
| --- | --- | --- |
| `getDepinSupport()` | `ping` | Checks the capabilities above; returns `{ maxDecryptBytes }` |
| `depinSessionBegin({ token, poolPubKey, poolRoot, addressType?, ttlMinutes?, ratePerMin? })` | `depin_session_begin` | One physical approval. Caches the session capability key |
| `getDepinIdentity({ addressType? })` | `get_depin_identity` | Address, public key, genesis and path. Prompts outside a session |
| `depinPrepareRpc(request)` | `depin_prepare_rpc` | The device builds and signs the request; returns `{ id, params }` |
| `depinOpenReply(reply)` | `depin_open_reply` | Pass the complete JSON-RPC response; returns `plaintext_b64` |
| `depinSign({ token, sender, timestamp, messageType, encryptedPayloadHex })` | `depin_sign` | DER signature over the format-3 digest |
| `depinDecryptPayload({ token, sender, timestamp, messageType, encryptedPayloadHex })` | `depin_decrypt_payload` | Opens a received envelope; `not_for_us` when it is not for this identity or does not authenticate |
| `depinDecrypt(messageHex)` | `depin_decrypt` | Opens a complete serialized message on the session channel |
| `depinSessionStatus()` / `depinSessionEnd()` | `depin_session_status` / `depin_session_end` | Require the cached key |
| `getDepinSessionKey()` / `setDepinSessionKey(key)` | — | Persist the key only in the OS keystore |
| `depinSignDigest(digestHex)` | `depin_sign_digest` | Signs a transaction sighash with the DePIN key, with a physical confirmation. For the pubkey-reveal spend; not session-gated |

Binary fields always travel as Base64 and are checked against
`depin_max_decrypt_bytes` before any USB I/O.

The device keeps one RPC request in flight: call `depinOpenReply` for the
reply to the last `depinPrepareRpc` before preparing the next one. The client
serializes its device calls for that reason.

#### Membership

To send or receive, the DePIN address must hold a token of the pool and its
public key must be visible on-chain, so the pool and the other members can
encrypt to it. Fund the DePIN address and spend from it once, signing with
`depinSignDigest`. Bootstrap works without membership.

### DePIN messaging in the PQ mode (RPC 7, envelope format 4)

In the PQ mode the host runs the pool transport with
`@neuraiproject/neurai-depin-msg` **6.0.1 or later**: discovery, the
encapsulation to the pool's ML-KEM-768 transport key, sealing, the check of the
pool's ML-DSA-44 signature, recipient lookup and content encryption. None of it
needs a secret. The device keeps the identity's signing key and its receive/v1
ML-KEM-768 reception key (derived from the seed, like the SDK's
`deriveDepinReceiveKeys`) and does every operation that needs them.

`createDepinDevicePqIdentity` turns the device into the identity object the
SDK's PQ flows take, so the same code reads and sends with a software key or
with the device:

```ts
import * as sdk from "@neuraiproject/neurai-depin-msg";
import { createDepinDevicePqIdentity } from "@neuraiproject/neurai-sign-esp32";

// The SDK's transport: call(method, params) resolves with the JSON-RPC `result`.
const rpc = { call: (method, params) => jsonRpc(url, method, params) };
const pool = await sdk.getDepinPoolInfo({ rpc, trust: { mode: "pinned", pin }, network: "test" });

// One physical approval: channel, address family, pool root and pool address.
const identity = await createDepinDevicePqIdentity({
  device,
  token: "&POOL/CHANNEL",
  poolRoot: pool.context.pool_root,
  poolAddress: pool.context.pool_address,
  addressType: "legacy", // or "strict_ecdsa"; "strict_pq" on testnet
});

const { challenge } = await sdk.requestDepinChallenge({ rpc, context: pool.context, identity, token: identity.token });
const page = await sdk.receiveDepinMessages({
  rpc, context: pool.context, identity, token: identity.token, challenge, network: "test",
});

const built = await sdk.buildDepinMessageForPool({
  rpc, context: pool.context, identity, token: identity.token, network: "test",
  timestamp: Math.floor(Date.now() / 1000), messageType: "group", message: "Hello",
  maxRecipients: pool.info.maxrecipients,
});
await sdk.submitDepinMessage({ rpc, context: pool.context, identity, messageHex: built.hex });

await identity.end();
```

What the identity does:

- **`signMessage(text, info)`** sends RPC 7 requests to `depin_pq_sign_request`
  and format-4 messages to `depin_pq_sign_message`. The device rebuilds each
  preimage from the structured fields and signs only for its own address, the
  session channel and the pinned pool; the identity checks that what the device
  signed is the text the SDK asked for (`DEVICE_MISMATCH` otherwise).
- **`openPayload(payload, context, header)`** opens a format-4 envelope on the
  device (`depin_pq_open`): neither the reception key nor any shared secret
  leaves it. Only this identity's entry crosses the serial line (a format-4
  envelope with that single entry opens exactly like the whole one), so a read
  costs the same with 2 recipients or 50. An envelope without an entry for the
  identity, or of another channel, never reaches the device.
- A message that does not open fails alone, with code `DEPIN_REPLY_DECRYPT`.
  Anything else (session ended, `rate_limited`, link lost) aborts the receive,
  so the SDK never moves a cursor past messages that were not read.

Pass the app's device queue as `exclusive` when other parts of the app talk to
the device; every device call of the identity runs inside it. Each request
signature and each envelope opened counts against the session's `ratePerMin`
(default 100, up to 1000).

The address families and their keys:

| `addressType` | Address | Signing key |
| --- | --- | --- |
| `legacy` | P2PKH | `m/44'/<coin>'/100'/0/0` |
| `strict_ecdsa` | witness v3 (`tnq1r…` / `nq1r…`) | `m/84'/<coin>'/100'/0/0` |
| `strict_pq` | witness v2 (`tpq1z…`), testnet only | ML-DSA-44, `m_pq/100'/1'/100'/0'/0'` |

Every family reads with its receive/v1 key: HKDF-SHA512 of the BIP39 seed over
the genesis and the address's `dest_id`, then ML-KEM-768 key generation. With
fewer than 24 mnemonic words the device reports `receiveWarning`.

#### Registering the reception key (NKEM)

Senders encrypt to the key an address published on-chain in an `NKEM` output.
`depinKemRegister` signs that registration: build an unsigned transaction with
one input spending plain XNA of the DePIN address, output 0 back to the same
address and output 1 the value-0 script of `sdk.buildNkemScript(kemPublicKey)`,
and pass the previous transaction of that input. The device checks the whole
template against its own key and always asks for a physical approval showing
the fee.

```ts
const key = await device.getDepinKemKey({ addressType: "legacy" }); // prompts outside a session
const signed = await device.depinKemRegister({ txHex: unsignedHex, prevTxHex, addressType: "legacy" });
// broadcast signed.tx
```

#### Device calls (PQ mode)

| Method | Device command | Notes |
| --- | --- | --- |
| `getDepinPqSupport()` | `ping` | Requires `depin_pq_v1`, RPC 7, format 4 and ML-KEM-768 |
| `depinPqSessionBegin({ token, poolRoot, poolAddress, addressType?, ttlMinutes?, ratePerMin? })` | `depin_session_begin` (`mode: "pq"`) | One physical approval; derives the keys first |
| `getDepinKemKey({ addressType? })` | `get_depin_kem_key` | Reception key, key id, `dest_id`. Prompts outside a session |
| `depinPqSignRequest({ method, request })` | `depin_pq_sign_request` | `request` as `createDepinRpcRequestPQ` builds it |
| `depinPqSignMessage({ token, sender, timestamp, messageType, encryptedPayloadHex })` | `depin_pq_sign_message` | Signature and `message_hash` |
| `depinPqOpen({ token, sender, timestamp, messageType, encryptedPayloadHex })` | `depin_pq_open` | `not_for_us` / `not_authentic` |
| `depinKemRegister({ txHex, prevTxHex, addressType? })` | `depin_kem_register` | Always asks; returns `{ tx, txid }` |

It requires NeuraiHW firmware that advertises `depin_pq_v1`,
`depin_pq_rpc_version: 7`, `depin_pq_message_format: 4` and
`depin_kem_suite: "ML-KEM-768"` in `ping` (the Matrix builds of 0.2.5 and later).

### Provision an unconfigured device (`setup_seed`)

Firmware with the security layer boots **unconfigured** until a seed is stored
(and **locked** at every boot after that, until the owner enters the PIN on the
device). Instead of typing 12/24 words with two buttons, a host that holds the
mnemonic (e.g. it just generated the wallet) can push it over USB:

```javascript
// 1) Where is the device at?
const state = await device.getDeviceState(); // "ready" | "locked" | "unconfigured"

if (state === "unconfigured") {
  // 2) Send the seed. The owner must physically approve a SUMMARY on the
  //    device within 60 s (word count + network + key type — never the words).
  const res = await device.setupSeed({
    mnemonic: "word1 word2 ... word12",  // 12 or 24 BIP39 words
    network: "testnet",                  // REQUIRED: "mainnet" | "testnet"
    keyType: "pq",                       // REQUIRED: "legacy" | "ecdsa" | "pq" (ecdsa/pq = testnet-only)
  });
  console.log(res.state);                // "pin_required"

  // 3) The owner now creates the PIN ON THE DEVICE (it never travels over
  //    USB). Poll until the seed is encrypted and the keys are derived:
  await device.waitUntilReady();         // default: every 2 s, up to 5 min
}

// 4) Normal operation from here.
const info = await device.getInfo();
```

Notes:

- `setup_seed` is **only accepted while no encrypted seed is stored** (first
  boot, dev-fallback firmware, or after an on-device wipe). On a configured
  device it throws `"Device already configured: wipe it on-device first"`
  without prompting — it can never overwrite an existing wallet.
- If the owner rejects (or the 60 s pass) you get `"User cancelled"`; if they
  cancel during PIN entry the device stays unconfigured and you can simply call
  `setupSeed` again.
- `getDeviceState()` distinguishes `locked` (ask the user to enter the PIN on
  the device) from `unconfigured` (provisioning applies) by parsing the
  firmware's gate errors; it never prompts and is safe to poll.
- **Security:** the mnemonic transits the host OS and the USB link in
  plaintext — acceptable when this host generated the seed, but entering the
  words directly on the device remains the more private path.

## ECDSA mode (strict witness v3)

A device set up with `keyType: "ecdsa"` (testnet only, NeuraiHW firmware
after 0.2.6) uses the same secp256k1 seed handling as `legacy`, but its keys live
under `m/84'/<coin>'/0'/<change>/<index>` and its addresses are strict ECDSA
witness v3 (`tnq1r…`; neurai-key 5 network `xna-test`):

- `info.address` / `getAddress()` give the `tnq1r…` address of `m/84'/1'/0'/0/0`.
  `getAddress()` checks it against the pubkey and fills `commitment` /
  `authDescriptor`.
- `getBip32Pubkey()` exports the `m/84'/1'/0'` account xpub, so a host can
  derive the receive/change addresses itself (`ecdsaAddressFromPublicKey`).
- Spending goes through `sign_psbt` like `legacy` (`NetworkType` `xna-test`):
  the device signs each v3 input with the strict AuthScript sighash and the
  library finalizes the witness `[0x02, sig, pubkey33, 0x51]`. Outputs to the
  device's own `m/84'` keys are only shown as change when they pay its v3 (or
  P2PKH) script.
- `signMessage()` returns a strict AuthScript message signature (the node's
  `StrictAuthScriptMessageHash` over the address commitment), base64, like
  neurai-key 5 does for `xna-test` addresses.

## Post-Quantum (PQ / ML-DSA-44) support

The device operates in one mode at a time, declared via `info` on two
orthogonal axes:

- **network**: `mainnet` / `testnet`
- **key_type**: `legacy` (secp256k1 P2PKH, `m/44'`) / `ecdsa` (secp256k1
  strict AuthScript witness v3, `m/84'`, testnet-only) / `pq` (ML-DSA-44
  AuthScript, testnet-only)

The library reads `info.key_type` and routes automatically — the same
`getAddress()` / `signTransaction()` calls work in every mode. The PQ address
is strict PQ witness v2 (`pq1z…` mainnet / `tpq1z…` testnet; authType `0x01`,
witnessScript `OP_TRUE` fixed by consensus), the node wallet's PQ address. It
cannot be represented in a PSBT, so spending from PQ uses a raw-transaction
transport (`sign_tx`) under the hood. See
[`docs/pq-protocol-design.md`](./docs/pq-protocol-design.md).

> The device exposes **only the public key** of its single address; the library
> derives the address from that pubkey + mode and checks it against the address
> the device reports. The firmware sends `auth_type` / `witness_script` /
> `witness_version` in snake_case; `getAddress()` returns them as `authType` /
> `witnessScript` / `witnessVersion`.

> Firmware up to 0.2.7 used the generic AuthScript v1 address of the same key
> (`nc1p…`/`tnc1p…`, `5120<C>`) and reports no `witness_version`. Current
> firmware (capability `sign_tx_pq_strict`) still signs inputs at that old
> address, so coins left there stay spendable: `sign_tx` signs each input by its
> `script_pub_key`. Older firmware signs every input as v1, so
> `signPqRawTransaction` refuses `pq1z…` inputs for it before sending anything.
> Strict ECDSA v3 prevouts are always refused.

> Firmware built against uNeurai < 0.2.0 still reports its v1 address as
> `nq1p…`/`tnq1p…` in `info`; `getInfo()` / `getAddress()` re-encode it to the
> valid `nc1p…`/`tnc1p…` form (same scriptPubKey).

### Read a PQ address

```javascript
const device = new NeuraiESP32();
await device.connect();

const info = await device.getInfo();
console.log(info.key_type); // "pq"
console.log(info.network);  // "NeuraiTest"

// In PQ mode the device returns only the pubkey; the library derives the address.
const addr = await device.getAddress(); // requires confirmation on device
console.log(addr.type);       // "pq"
console.log(addr.address);    // "tpq1z..."
console.log(addr.commitment); // 32-byte AuthScript commitment (hex)
```

### Send to a PQ address (from a legacy ECDSA wallet)

No special handling is needed: pass any AuthScript destination (`tnc1p…`,
`tpq1z…`, `tnq1r…`, or the mainnet forms) to `signTransaction`/`buildPSBT`. The
library encodes the output script (`OP_1`/`OP_2`/`OP_3` `0x20 <commitment>`)
automatically and checks that the address belongs to the PSBT's chain; the
ECDSA inputs are still signed via `sign_psbt`.

```javascript
const result = await device.signTransaction({
  utxos: [/* legacy P2PKH UTXOs with rawTxHex */],
  outputs: [{ address: "tnc1p...", value: 100000000 }], // PQ destination
  changeAddress: address,
});
```

### Spend from a PQ address

When the device is in PQ mode, `signTransaction` routes to the PQ path
(`signPqTransaction`): it builds an unsigned raw transaction, sends it with
per-input metadata via `sign_tx`, and returns the fully-signed transaction.
Change defaults to the device's own single address.

```javascript
const result = await device.signTransaction({
  utxos: [
    {
      txid: "abcd1234....",
      vout: 0,
      satoshis: 100000000,
      scriptPubKey: "5220<32-byte commitment>", // the PQ address script (strict v2; "5120…" for the old v1 address)
      type: "pq",
      // sighashAmount: 0,  // use 0 for asset-wrapped inputs
    },
  ],
  outputs: [{ address: "tnc1p...", value: 50000000 }],
  // changeAddress defaults to the device's PQ address
});

console.log(result.txHex); // signed raw tx, ready to broadcast via the node RPC
console.log(result.txId);
```

### Verify a device signature (optional)

You can independently verify the ML-DSA-44 signature the device produced by
recomputing the AuthScript sighash and checking it against the pubkey (using
`@noble/post-quantum`, which is not a runtime dependency of this library):

```javascript
import {
  extractPQWitness,
  pqAuthScriptSighash,
} from "@neuraiproject/neurai-sign-esp32";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";

const w = extractPQWitness(result.txHex, 0);
const sighash = pqAuthScriptSighash({
  tx: result.txHex,
  inputIndex: 0,
  amount: 100000000,      // the prevout amount used for that input
  witnessVersion: 2,      // a tpq1z… input; 1 (default) for the old tnc1p… address
});
const ok = ml_dsa44.verify(w.signature, sighash, w.pubkey); // verify(sig, msg, pub)
```

`pqAuthScriptSighash` computes the generic witness-v1 sighash by default. The
strict families use a different preimage (the witness version byte is written
before `authType`, and the scriptCode is always `OP_TRUE`); a v1-style
signature is **not** valid for them:

```javascript
import { strictAuthScriptSighash } from "@neuraiproject/neurai-sign-esp32";

// Strict PQ v2 (pq1z…) or strict ECDSA v3 (nq1r…) input
const h = strictAuthScriptSighash({ tx, inputIndex: 0, amount, witnessVersion: 2 });
// witness: [authType, sig||hashType, pubkey, 0x51] (v2: authType 0x01 + 0x05||pq_pubkey,
//          v3: authType 0x02 + compressed secp256k1 pubkey)
```

Current firmware signs strict PQ v2 and generic v1 inputs through `sign_tx`
(capability `sign_tx_pq_strict`; up to 0.2.7 v1 only) and, with uNeurai >=
0.2.0, strict ECDSA v3 inputs through `sign_psbt`.

[`examples/browser-test.html`](./examples/browser-test.html) demonstrates this
full flow end-to-end (read PQ address → sign a test transaction → verify the
ML-DSA-44 signature).

### Check Web Serial API support

```javascript
import { NeuraiESP32 } from "@neuraiproject/neurai-sign-esp32";

if (!NeuraiESP32.isSupported()) {
  console.log("Web Serial API not supported. Use Chrome, Edge, or Opera.");
}
```

## Manual browser smoke test

There is a browser demo at
[`examples/browser-test.html`](./examples/browser-test.html) that imports the
generated browser ESM bundle from `dist/browser.js`. It reads a PQ address from
the device and (in PQ mode) signs a test transaction and verifies the ML-DSA-44
signature.

Suggested flow:

1. Run `npm run build`.
2. Serve the **repository root** over HTTP (so `dist/` is reachable), for example
   `npx serve .` or `python3 -m http.server 8000`.
3. Open `http://localhost:8000/examples/browser-test.html` in Chrome or Edge.
4. Click `Conectar`, pick the port, and confirm on the device. The page shows the
   derived `tpq1z…` address (`tnc1p…` on firmware up to 0.2.7).
5. Click `Firmar transacción de prueba` and confirm on the device. The page signs
   a fictitious transaction and shows `✓ Firma ML-DSA-44 VÁLIDA`.

> Serve from the repo root — serving only `examples/` leaves `../dist/browser.js`
> unreachable and the page cannot load the library.

## React Native / Android USB

The same library drives a NeuraiHW device from a React Native app over USB-C on
**Android** (iOS does not expose generic USB serial to apps). The device class
talks to a small transport interface, so the only platform-specific part is
moving raw bytes — all protocol logic (the 256-byte / 8 ms chunked writes, line
buffering, JSON parsing, timeouts) is shared.

The package does **not** depend on any native USB module. You adapt your chosen
module (e.g. `react-native-usb-serialport-for-android`, `react-native-serialport`,
or your own TurboModule) to the tiny `IUsbSerialDriver` interface and pass it in.

```ts
import {
  createNeuraiESP32OverUsb,
  bytesToBase64,
  base64ToBytes,
  type IUsbSerialDriver,
} from "@neuraiproject/neurai-sign-esp32/react-native";

// Adapt your native module here. This sketch assumes a module that exchanges
// data as base64 strings (the common case on Android).
const usbDriver: IUsbSerialDriver = {
  async open({ baudRate }) {
    const native = await MyUsbModule.open({ baudRate }); // your module
    return {
      write: (data) => native.send(bytesToBase64(data)),
      onReceive: (handler) => {
        const sub = native.onData((b64: string) => handler(base64ToBytes(b64)));
        return { remove: () => sub.remove() };
      },
      close: () => native.close(),
    };
  },
};

const device = createNeuraiESP32OverUsb(usbDriver);
await device.connect();
const info = await device.getInfo();
const { address } = await device.getAddress(); // user confirms on the device
const result = await device.signTransaction({ utxos, outputs, changeAddress: address });
console.log(result.txHex);
await device.disconnect();
```

From here the API is identical to the browser flow (`getInfo`, `getAddress`,
`signTransaction`, `signMessage`, `getBip32Pubkey`, PQ support…).

### Building a custom transport

`createNeuraiESP32OverUsb` is sugar over the same building blocks the Web Serial
transport uses. To target any other platform, implement `IByteChannel` (four
methods: `isOpen`, `onData`, `open`, `write`, `close`) and wrap it in a
`SerialProtocol`:

```ts
import { NeuraiESP32, SerialProtocol, type IByteChannel } from "@neuraiproject/neurai-sign-esp32";

class MyByteChannel implements IByteChannel { /* … */ }

const device = new NeuraiESP32({ transport: new SerialProtocol(new MyByteChannel()) });
```

You do **not** need to replicate the chunked-write workaround in your channel —
`SerialProtocol` handles it for every transport.

### Android setup notes

- Add `<uses-feature android:name="android.hardware.usb.host" />` to the app
  manifest, and request runtime USB permission for the device.
- The ESP32-S3 enumerates with USB vendor id `0x303a` (and CDC bridges such as
  `0x10c4`, `0x1a86`, `0x0403`, `0x067b` for other boards).
- Open the port at **115200** baud, 8-N-1.

## Build outputs

After `npm run build`, the package publishes:

- `dist/index.js`: primary ESM entry
- `dist/index.cjs`: CommonJS entry
- `dist/browser.js`: explicit browser ESM entry
- `dist/react-native.js`: React Native entry (no Web Serial; adds the USB transport)
- `dist/NeuraiSignESP32.global.js`: IIFE bundle exposing `globalThis.NeuraiSignESP32`
- `dist/index.d.ts` / `dist/react-native.d.ts`: public types (ESM)
- `dist/index.d.cts`: the same types for `require` (CommonJS)

`npm run test:types` compiles the consumers in `types-test/` (ESM, CommonJS,
browser and React Native) against the built declarations in NodeNext, Node16
and Bundler. `npm run test:package` packs the tarball, installs it in a clean
project and checks runtime and types there, with TypeScript 5.3 too (the
oldest release the declarations support).

## UTXO requirements

Each UTXO requires the `rawTxHex` field — the full raw hex of the previous
transaction. This is needed because P2PKH inputs use `nonWitnessUtxo` in the
PSBT spec. Any Neurai transaction version is accepted, version 3 (NIP-014
reference inputs) and Seldon v1 private spends included, and it must hash to
the txid the input spends. You can get it from your Neurai node:

```javascript
const rawTxHex = await rpc("getrawtransaction", [txid]);
```

## Networks

The public model has two orthogonal axes: **network** (`mainnet`/`testnet`) and
**key_type** (`legacy`/`ecdsa`/`pq`). The device declares both via `info`. Internally
these resolve to a `NetworkType` identifier:

| network | key_type | Internal `NetworkType` | Coin type | Address prefix | neurai-key 5 name |
|---|---|---|---|---|---|
| mainnet | legacy | `xna` | 1900 | `N…` (P2PKH) | `xna-legacy` |
| testnet | legacy | `xna-test` | 1 | `t…` (P2PKH) | `xna-legacy-test` |
| testnet | ecdsa | `xna-test` | 1 | `tnq1r…` (strict ECDSA v3, `m/84'`) | `xna-test` |
| mainnet | pq | `xna-pq` | 1900 | `pq1z…` (strict PQ v2) | `xna-pq` |
| testnet | pq | `xna-pq-test` | 1 | `tpq1z…` (strict PQ v2) | `xna-pq-test` |

Up to firmware 0.2.7 the PQ address was the generic AuthScript v1 one of the
same key (`nc1p…`/`tnc1p…`, neurai-key `xna-authscript[-test]`); the
`NetworkType` names the device's ML-DSA-44 key, not one address family.

`xna-legacy` / `xna-legacy-test` (coin type 0) remain available for the legacy
coin-type-0 derivation and are unrelated to `key_type: "legacy"` (neurai-key 5
calls the mainnet one `xna-old-legacy`). Use
`resolveNetwork(network, keyType)` to map the two axes to a `NetworkType`.

### Naming differences with `@neuraiproject/neurai-key` 5

This package's `NetworkType` names predate neurai-key 5 and keep their meaning.
Two of them are spelled like key-5 networks that mean something else:

| name | here | in neurai-key 5 |
|---|---|---|
| `xna` | Legacy P2PKH, coin type 1900 | strict ECDSA witness v3 (`nq1r…`) |
| `xna-legacy` | Legacy P2PKH, coin type 0 | Legacy P2PKH, coin type 1900 |

`xna-pq` is the ML-DSA-44 key of the device; its address is strict PQ witness
v2 (`pq1z…`), as in neurai-key 5 (up to 0.12 this package documented it as
AuthScript v1, the address of firmware up to 0.2.7).

- `getNetwork()` also accepts the key-5 names that are unambiguous here:
  `xna-old-legacy` (= `xna-legacy`), `xna-authscript` / `xna-authscript-test`
  (= `xna-pq` / `xna-pq-test`).
- `fromNeuraiKeyNetwork(name)` translates a key-5 name with key-5 semantics
  (`"xna-legacy"` → `"xna"`, `"xna-pq"` and `"xna-authscript"` → `"xna-pq"`,
  …) and throws a descriptive error for `xna`/`xna-test` (strict ECDSA, signed
  through `sign_psbt` with this package's `xna`/`xna-test`).
- The DePIN identity key is `m/44'/1900'/100'/0/0` (`m/44'/1'/100'/0/0` on
  testnet). Its address is Legacy P2PKH by default, or strict ECDSA witness v3
  with `addressType: "strict_ecdsa"`.

## Address types

| Family | Witness | HRP (main / test) | scriptPubKey | authType | witnessScript | neurai-key 5 |
|---|---|---|---|---|---|---|
| Legacy P2PKH | — | Base58 `N…` / `t…` | `76a914…88ac` | — | — | `xna-legacy`, `xna-old-legacy` |
| Generic AuthScript | v1 | `nc` / `tnc` → `nc1p…` | `51 20 <C>` | any | any | `xna-authscript` |
| Strict PQ (ML-DSA-44) | v2 | `pq` / `tpq` → `pq1z…` | `52 20 <C>` | `0x01` | `0x51` (fixed) | `xna-pq` |
| Strict ECDSA (secp256k1) | v3 | `nq` / `tnq` → `nq1r…` | `53 20 <C>` | `0x02` | `0x51` (fixed) | `xna` |

`C = taggedHash("NeuraiAuthScript", witnessVersion || auth_descriptor || SHA256(witnessScript))`.

- `decodeAddress()` follows the node: Bech32m first (any case, only these
  HRP/version pairs), Base58 otherwise. `nq1p…`/`tnq1p…` (the old witness-v1
  encoding) is rejected with a hint to use `nc1p…`/`tnc1p…`. The result keeps
  `type: "pq"` for every Bech32m address (as before) and adds `family`
  (`"authscript"` | `"pq"` | `"ecdsa"`), `witnessVersion` and `network`.
- `encodeDestinationScript()` emits `OP_1`/`OP_2`/`OP_3 0x20 <C>`.
- **Activation:** all three AuthScript families activate on the reset testnet
  at block 10 and on regtest at block 1. Before activation the node refuses `pq1…`/`nq1…` addresses because an
  `OP_2`/`OP_3` output is anyone-can-spend there. The library cannot know the
  activation state of the target chain: do not pay to v2/v3 addresses where
  they are not active.
- PSBT inputs: P2PKH, or strict ECDSA v3 prevouts (the finalizer builds the
  witness `[0x02, sig, pubkey, 0x51]`; needs firmware with uNeurai >= 0.2.0).
  Generic v1 and strict v2 inputs cannot go through a PSBT.

## Chunked serial writes (important)

The ESP32 CDC serial buffer can lose data when the host sends a large payload
in a single write. This is a known issue with USB CDC on ESP32-S3 — the
firmware's `Serial.read()` loop cannot drain the buffer fast enough if the
host flushes several kilobytes at once.

This library works around the problem by splitting every outgoing message into
**256-byte chunks** with a **8 ms pause** between each one.

The newline terminator (`\n`) is sent separately after all chunks, so the
firmware only processes the command once the full JSON has arrived.

If you build your own serial transport, make sure to replicate this chunked
write strategy — otherwise `sign_psbt` commands (which carry large base64
payloads) will fail silently or produce corrupted data on the device.

## Device protocol

The library communicates with the ESP32 firmware over USB Serial (115200 baud)
using JSON messages. Supported commands:

| Command | Confirmation | Timeout |
|---|---|---|
| `info` | None | 5s |
| `setup_seed` | Physical button (summary on screen) | 60s approval + on-device PIN entry |
| `get_address` | Physical button | 30s |
| `get_bip32_pubkey` | Physical button | 30s |
| `sign_psbt` | Physical button + TX review | 60s |
| `sign_tx` (PQ) | Physical button + TX review | per-heartbeat (ML-DSA is slow) |
| `sign_message` | Physical button | 30s |
| `depin_session_begin` | Physical button (channel, pool root and key on screen) | 30s |
| `get_depin_identity` | Physical button outside a session; none inside one | 30s |
| `depin_prepare_rpc` | None (session-gated, rate-limited) | 30s |
| `depin_open_reply` | None (session-gated, rate-limited) | 30s |
| `depin_sign` | None (session-gated, rate-limited) | 30s |
| `depin_decrypt_payload` | None (session-gated, rate-limited) | 30s |
| `depin_decrypt` | None (session-gated, rate-limited) | 30s |
| `depin_sign_digest` | Physical button | 30s |
| `depin_session_status` | None (session-key gated) | 10s |
| `depin_session_end` | None (session-key gated) | 10s |

`info` reports `key_type` (`"legacy"` | `"ecdsa"` | `"pq"`). In PQ mode, `get_address`
returns the public key plus `auth_type` / `witness_script` / `witness_version`
(the library derives the address and checks the reported one) and signing uses
`sign_tx` (raw transaction) instead of `sign_psbt`. `sign_tx` signs strict PQ v2
and generic AuthScript v1 inputs by their `script_pub_key` on firmware with the
`sign_tx_pq_strict` capability, v1 inputs only before.

While the device is **locked** (encrypted seed stored, PIN pending) or
**unconfigured** (no seed), the firmware rejects every command except
`setup_seed` with a distinct error message; `getDeviceState()` parses those
into `"locked"` / `"unconfigured"`.

## API

### `NeuraiESP32`

Main class for device interaction.

| Method | Description |
|---|---|
| `connect()` | Open USB Serial connection (browser dialog) |
| `disconnect()` | Close connection |
| `ping()` | Detect/handshake the device (no confirmation, no wallet-identifying data) — use this to enumerate devices |
| `getDeviceState()` | `"ready"` \| `"locked"` \| `"unconfigured"` — safe to poll, no confirmation |
| `setupSeed({ mnemonic, network, keyType })` | Provision an unconfigured device with a host-held seed (owner approves on device, then sets the PIN there) |
| `waitUntilReady(opts?)` | Poll until the device is operational (after `setupSeed` PIN entry or unlock) |
| `getInfo()` | Get device info incl. `key_type` (**requires confirmation** on consent-model firmware) |
| `getAddress()` | Get address + pubkey (requires confirmation); derives the address from the pubkey + mode and checks the reported one |
| `getBip32Pubkey()` | Get account xpub (requires confirmation) |
| `signPsbt(base64)` | Sign a PSBT (requires confirmation) |
| `signPsbt(base64, display?)` | Sign a PSBT and optionally send display metadata |
| `signMessage(message)` | Sign a message to prove address ownership (requires confirmation) |
| `getDepinSupport()` and the `depin*` methods | DePIN messaging over RPC 6; see [DePIN messaging](#depin-messaging-rpc-6-envelope-format-3) |
| `getDepinPqSupport()` and the `depinPq*` / `*Kem*` methods | DePIN PQ mode; see [the PQ mode](#depin-messaging-in-the-pq-mode-rpc-7-envelope-format-4) |
| `signTransaction(opts)` | Build + sign + finalize in one call; auto-routes legacy (PSBT) vs PQ (`sign_tx`) by device mode |
| `signPqTransaction(opts)` | Spend from a PQ address: build raw tx + sign via `sign_tx` (used internally by `signTransaction` in PQ mode) |
| `signPqRawTransaction(opts)` | Sign an unsigned raw tx built by the host via `sign_tx`; pings for `sign_tx_pq_strict` when an input is `5220…` |
| `signsStrictPqInputs()` | Whether the firmware signs strict PQ v2 inputs (capability `sign_tx_pq_strict`) |

### Post-Quantum helpers

| Function | Description |
|---|---|
| `isWitnessAddress(addr)` | True for valid `nc1p…`/`pq1z…`/`nq1r…` (and testnet) AuthScript addresses |
| `isPQAddress(addr)` | Deprecated alias of `isWitnessAddress` (true for every AuthScript family, not only ML-DSA keys) |
| `getAddressFamily(addr)` | `"legacy"` \| `"authscript"` \| `"pq"` \| `"ecdsa"` |
| `decodeAddress(addr)` | Decode any address (`{ type, family, witnessVersion, network, commitment \| hash, … }`) |
| `encodeDestinationScript(addr)` | Output scriptPubKey for any supported address |
| `publicKeyToAddress(pubkeyHex, { network, keyType, witnessVersion? })` | Derive an address from a public key + mode (`ecdsa`: `nq1r…`/`tnq1r…`; `pq`: strict v2 `pq1z…` by default, `witnessVersion: 1` for `nc1p…`) |
| `pqAddressFromPublicKey(pubkey, params)` | PQ address in the family of `params` (`getPQNetworkParams(network, 2 \| 1)`, 2 by default) |
| `ecdsaAddressFromPublicKey(pubkey33, network)` | Strict ECDSA v3 address (`nq1r…`/`tnq1r…`) |
| `authScriptCommitment(opts)` / `pqCommitment` / `ecdsaCommitment` | Versioned AuthScript commitments |
| `normalizeDeviceAuthScriptAddress(addr)` | Re-encode a pre-0.2.0 firmware `nq1p…`/`tnq1p…` address as `nc1p…`/`tnc1p…` |
| `resolveNetwork(network, keyType)` | Map the two axes to a `NetworkType` |
| `fromNeuraiKeyNetwork(name)` | Translate a neurai-key 5 network name to a `NetworkType` |
| `buildUnsignedPQTransaction(opts)` | Build the unsigned raw tx + per-input metadata for `sign_tx` (strict PQ v2 and v1 prevouts) |
| `assertSignTxPrevoutScript(spk, index, strictPq?)` | Throw for a prevout `sign_tx` cannot sign (v3 always, v2 unless `strictPq`) |
| `SIGN_TX_PQ_STRICT_CAPABILITY` | `"sign_tx_pq_strict"`, the `ping` capability of firmware that signs strict PQ v2 inputs |
| `extractPQWitness(signedTxHex, index?)` | Decode the AuthScript witness (`authType`, `signature`, `pubkey`, `witnessScript`) |
| `pqAuthScriptSighash(opts)` | Recompute the AuthScript sighash (to verify device signatures); witness v1 by default, `witnessVersion: 2 \| 3` for strict |
| `strictAuthScriptSighash(opts)` | Strict v2 / v3 sighash (`… locktime \|\| witnessVersion \|\| authType \|\| hashType`) |

### `buildPSBT(options)`

Build an unsigned PSBT for P2PKH (and strict ECDSA v3) inputs. Outputs may pay
to any Neurai address type. Returns base64 string.

### `buildPSBTFromRawTransaction(options)`

Build an unsigned PSBT from an already-created raw unsigned transaction plus
input metadata. This is the preferred path when the wallet already handles coin
selection, fee calculation, asset outputs, and change outputs externally.
`inputs[i]` must describe input `i` (`txid:vout`); unlocking data in the raw
transaction is not carried. Any Neurai transaction version is accepted, and
`witnessScript` puts the script behind an AuthScript input (a covenant) in the
PSBT for signers that handle it (Neurai Connect); the device does not.

### `finalizePSBT(base64, network)`

Finalize a signed PSBT. Returns `{ txHex, txId }`.

### `finalizeSignedPSBT(originalPsbtBase64, signedPsbtBase64, network)`

Merge a signed PSBT (from the device or another signer) with the original PSBT,
finalize the inputs it signed and extract the transaction; unsigned inputs are
left empty. A standard PSBT is combined: a field the two disagree on, or a
different transaction, is an error. Only an answer that is not a readable PSBT
is read as the minimal form `uNeurai` writes, and only if its transaction is
byte for byte the original one. A signature whose sighash byte differs from the
input's `sighashType` is rejected (it is no longer adjusted).

### `assertDeviceCanSignPSBT(base64, capabilities)`

Call `await device.ping()` on each connection. In 0.14.0, `signPsbt` accepts
an input spending output 1 of a Seldon withdrawal to strict ECDSA v3 when
the connected firmware advertises `seldon_v1_prevout`. With older firmware
or without a handshake it stops before sending the PSBT. Version-3 transactions,
version-3 previous transactions and covenant inputs remain unsupported.
A v3 witness program and a version-3 transaction are independent concepts.

Firmware integrators should link uNeurai 0.4.0 or later, test a full PSBT
round trip, and add this entry to the capabilities array in the ping handler.

```cpp
#ifdef UNEURAI_SELDON_V1_PREVOUT
    caps.add("seldon_v1_prevout");
#endif
```

### `validatePSBT(base64, network)`

Check if a PSBT base64 string is readable under the Neurai PSBT profile
(previous transactions matching their outpoints). Returns boolean.

[Check the TypeScript definitions](./dist/index.d.ts) for all the details.

## Browser support

The default transport requires the Web Serial API: Chrome 89+, Edge 89+,
Opera 75+. Firefox and Safari are not supported.

For non-browser platforms (React Native / Android USB, Node test doubles, …)
inject a custom transport instead — see
[React Native / Android USB](#react-native--android-usb).


## Exact amounts (0.6.1)

`IUTXO.satoshis`, `IPQUTXO.satoshis`, output `value`, PQ `amount` and
`sighashAmount` accept `bigint`, integer strings, or safe integer numbers. These
are **raw protocol units**, not decimal XNA or asset units. Values must be
non-negative and no greater than `2100000000000000000n`. Already unsafe numbers
are rejected; converting a rounded number to bigint cannot restore its digits.

```ts
const output = { address: destination, value: 10000000000000001n };
// The same exact amount can be passed as value: '10000000000000001'.
```

Both high-level builders sum funds, calculate change and subtract fees in bigint.
`feeRate` accepts a number or decimal string in satoshis per byte. Fractional
rates are multiplied exactly and rounded upward to a whole satoshi once.

Asset transactions prepared externally should use `buildPSBTFromRawTransaction`
(legacy) or `signPqRawTransaction` (PQ). Their asset payload quantities remain
encoded in the transaction bytes at scale 10^8, independent of asset divisibility.
The high-level address/value output builders construct XNA payment outputs;
they do not create asset transfer payloads. For asset-wrapped PQ inputs, pass
`amount: 0` to the raw signing API, or `sighashAmount: 0` when using the builder.
An asset quantity must never count toward XNA funding: an explicit zero prevout
value contributes zero to fees and payment funding, so separate XNA inputs are
required.

Display metadata uses decimal **strings** for large asset quantities and fees:

```ts
const display = buildAssetTransferDisplayMetadata({
  assetName: 'LARGE',
  assetAmount: '100000000.00000001',
  destinationAddress: destination,
  feeAmount: '0.00000249',
});
```

Plain strings retain their formatting. Invalid amounts, excess decimals and
unsafe large fractional numbers are rejected instead of silently rounded.
Direct signing calls validate display amounts too.

Before handing `sign_tx` to a transport, the library encodes safe raw amounts as
JSON numbers and larger ones as integer strings. Custom transports must preserve
those strings. The reviewed firmware reads `amount` using ArduinoJson
`as<unsigned long long>()`, which supports exact integer strings. Its local
ArduinoJson parser was checked on the host up to MAX_MONEY; this does not replace
an on-device signing and display check of the firmware installed on your ESP32.
No global bigint JSON serializer is required.

## Upgrading to 0.13.1

Reads previous transactions that are Seldon v1 private spends (Neurai 0.9.0
Positronic), with `@neuraiproject/neurai-create-transaction` `^0.10.2`. A PSBT
that spends the payout of a private withdrawal can be built for a Neurai
Connect signer; before, building it failed. NeuraiHW firmware cannot read that
transaction, so `assertDeviceCanSignPSBT` and `NeuraiESP32.signPsbt` refuse it
with their own message.

## Upgrading to 0.13.0

The device's PQ address is strict PQ witness v2 (`pq1z…` / `tpq1z…`), the PQ
wallet address of the node (`getnewaddress "" pq`) and of neurai-key `xna-pq`.
NeuraiHW firmware up to 0.2.7 used the generic AuthScript v1 address of the
same key (`tnc1p…`), which is a contract-style address; firmware 0.2.8 reports
the strict one and still signs for the old one.

- `getAddress()` reads `witness_version` (or, without it, the family of the
  reported address) and checks the reported address against the pubkey: a
  mismatch throws `The device reported …, but its public key gives …`.
- `signPqRawTransaction` signs `5220…` inputs on firmware with the
  `sign_tx_pq_strict` capability (it pings once to check) and refuses them
  for older firmware, which would sign them as v1. `buildUnsignedPQTransaction`
  takes `5220…` prevouts; `assertSignTxPrevoutScript` gains a `strictPq` flag.
- **Breaking:** `publicKeyToAddress(pubkey, { keyType: "pq" })` and
  `getPQNetworkParams(network)` default to strict v2. Pass `witnessVersion: 1`
  / `getPQNetworkParams(network, 1)` for the old `nc1p…` address.
- `fromNeuraiKeyNetwork("xna-pq" | "xna-pq-test")` returns `xna-pq` /
  `xna-pq-test` instead of throwing.

A wallet that stored the old `tnc1p…` address of a NeuraiHW PQ device must
read the address again (coins at the old address stay spendable with firmware
0.2.8).

## Upgrading to 0.12.0

Supports NeuraiHW devices in ECDSA mode (strict witness v3 at `m/84'`). No
breaking change for `legacy` and `pq` devices.

- `KeyType` gains `"ecdsa"`. Code that switches on `info.key_type` /
  `getAddress().type` must handle it; until it does, treating it as `legacy`
  derives the wrong (P2PKH) addresses.
- `setupSeed({ keyType: "ecdsa" })` provisions an ECDSA wallet; it throws
  `"ECDSA key type requires testnet"` on mainnet and rejects unknown key types
  before contacting the device.
- `getAddress()` in ECDSA mode checks the device's `tnq1r…` address against
  its pubkey and fills `commitment` / `authDescriptor`. A reply without `type`
  whose path starts with `m/84'` is read as `ecdsa`.
- `publicKeyToAddress(pubkey, { keyType: "ecdsa" })` returns the strict v3
  address; `resolveNetwork(network, "ecdsa")` returns `xna` / `xna-test`.

## Upgrading to 0.11.0

The device takes part in DePIN pools of the PQ mode (RPC 7, envelope format 4).
Classic-mode messaging is unchanged.

- New `createDepinDevicePqIdentity`: an identity for the PQ flows of
  `@neuraiproject/neurai-depin-msg` 6.0.1 or later, which passes the envelope
  to `signMessage` and the header to `openPayload`. The classic client still
  works with 5 and 6.0.0.
- New `NeuraiESP32` methods: `getDepinPqSupport`, `depinPqSessionBegin`,
  `getDepinKemKey`, `depinPqSignRequest`, `depinPqSignMessage`, `depinPqOpen`
  and `depinKemRegister`. New types `DepinPqAddressType`,
  `IDepinPqSessionResponse`, `IDepinKemKeyResponse`,
  `IDepinPqSignRequestResponse`, `IDepinPqSignMessageResponse` and
  `IDepinKemRegisterResponse`.
- New `DepinDeviceError` code `DEPIN_REPLY_DECRYPT`: the device could not open
  one message. The `UNSUPPORTED_POOL_MODE` message of the classic client now
  points to the PQ identity.
- Firmware: the strict ECDSA DePIN identity uses `m/84'/<coin>'/100'/0/0` (it
  was `m/44'`), so its address changes; register the new address's reception
  key again.

## Upgrading to 0.10.0

Follows Neurai DePIN-Test `e155e4b` (2026-12-07), which adds the DePIN PQ mode
(`doc/depin-pq-mode.md`). Classic-mode messaging is unchanged.

- `@neuraiproject/neurai-depin-msg` 6 is accepted as well as 5 (peer
  `^5.0.0 || ^6.0.0`). The client only uses its classic-mode functions, which
  6.0.0 keeps as in 5.0.0.
- New `DepinDeviceError` code `UNSUPPORTED_POOL_MODE`: the pool runs the PQ
  mode, which the device cannot use. Before, the same answer surfaced as
  `POOL_ERROR`. Code that switches on `error.code` and treats `POOL_ERROR` as
  the catch-all for pool failures should handle the new code too.
- Transactions: nothing changes. NIP-028 counts sigops and script work in the
  virtual size, but for the inputs this library signs (P2PKH, strict ECDSA v3,
  AuthScript v1 with ML-DSA-44) the weight is always the larger term, so the
  size estimate keeps its meaning.

## Upgrading to 0.9.2

`createDepinDeviceClient` works through `neurai-rpc-proxy`, which answers
`{ result }` without the JSON-RPC envelope. The client accepts that form as well
as a full envelope (whose `id` must match) and restores the envelope the device
expects. The device still authenticates every reply through the pool signature
over the request hash.

## Upgrading to 0.9.1

`getDeviceState()` (and `waitUntilReady()`) classify current firmware
correctly. That firmware answers `ping` in every state, so 0.9.0 always
reported `ready`, also for a locked or unconfigured device, and
`waitUntilReady()` returned before the owner created the PIN. The state now comes
from `depin_session_status` without a key, a gated command that never prompts
and changes nothing. Firmware that gated `ping` itself is still classified from
the `ping` error.

## Upgrading to 0.9.0

DePIN messaging moves to RPC 6 and format-3 envelopes, with NeuraiHW firmware
that runs the pool protocol on the device (NeuraiDepinMsg 2.0.0). The previous
messaging adapter and its device commands are removed, with no compatibility
layer:

- `createDepinDeviceIdentity`, `DepinDeviceIdentityError`,
  `derSignatureToRecoverable`, `neuraiSignedMessageDigest`,
  `NeuraiESP32.depinSignAuth` and the session permissions are gone. Use
  `createDepinDeviceClient`.
- `depinSessionBegin` takes an options object and requires the pool pin
  (`poolPubKey`, `poolRoot`).
- `depinDecryptPayload` and `depinSign` take the message header and
  `encryptedPayloadHex`; binary fields always travel as Base64.
- DePIN methods refuse firmware that does not advertise RPC 6 and format 3
  (`DepinDeviceError` `UNSUPPORTED_FIRMWARE`).

## Upgrading to 0.8.2

Previous transactions are read with `@neuraiproject/neurai-create-transaction`
`^0.10.0`, which follows the node's NIP-014 encoding (Neurai DePIN-Test
`d4ff4ef`, live on the testnet reset of 2026-11-05): reference inputs are
announced by flag `0x02` of the extended format, and a version 3 transaction
without them has the plain layout. With 0.8.1 a PSBT whose previous
transaction is version 3 in that encoding is unreadable. Version 3
transactions of the previous testnet (an empty reference list after the
outputs) no longer read. What the device signs does not change: NeuraiHW still
refuses a version 3 transaction or previous transaction.

## Upgrading to 0.8.1

React Native (Hermes): Buffer methods are no longer called on `subarray()`
results. Under Hermes a subarray of the bundled Buffer is a plain `Uint8Array`,
whose `toString("hex")` is not hex:

- reading the firmware's minimal PSBT refused a valid device answer as "a PSBT
  for a different transaction";
`src/psbt-device.test.ts` runs that path with Hermes' `subarray`.

## Upgrading to 0.8.0

The PSBT helpers no longer use bitcoinjs-lib's `Psbt`: they are built on the
PSBT module of `@neuraiproject/neurai-create-transaction` `^0.9.3` (BIP-174
version 0 whose transactions use the Neurai serialization). Same functions and
signatures; for the cases 0.7.2 supported (P2PKH and strict ECDSA v3 inputs,
transactions version 1/2) the PSBTs and transactions are byte for byte the
same.

- `buildPSBTFromRawTransaction` accepts version-3 transactions and the new
  `IPSBTInputMetadata.witnessScript`, for Neurai Connect signers. It now checks
  that each metadata entry describes its input (`txid:vout`).
- `NeuraiESP32.signPsbt` rejects, before the device is involved, what the
  firmware cannot sign: version-3 transactions or previous transactions, and
  inputs with a `witnessScript` (`assertDeviceCanSignPSBT`, exported).
- `finalizeSignedPSBT` no longer changes an input's `sighashType` to match the
  returned signature: a mismatch is an error. uNeurai's `PSBT::sign` signs with
  the input's `PSBT_IN_SIGHASH_TYPE` (`SIGHASH_ALL` when absent), so firmware
  answers match the PSBT they were given.
- `finalizeSignedPSBT` no longer falls back to the minimal-PSBT reader when a
  readable answer conflicts with the original or is for another transaction;
  the minimal reader itself checks the transaction against the original.
- Error messages of invalid PSBTs come from neurai-create-transaction.
- `npm run test:package` accepts dependencies not yet on npm as tarballs:
  `NEURAI_PACKAGE_CHECK_TARBALLS=/path/a.tgz,/path/b.tgz`.

## Upgrading to 0.7.2

Previous transactions may be Neurai version-3 transactions (privacy pools and
state threads create them; NIP-014 serializes their reference inputs, even an
empty list). bitcoinjs-lib cannot read them and failed with "Transaction has
unexpected data" while building or finalizing a PSBT that spends one of their
outputs. The PSBT helpers now read every `nonWitnessUtxo` with the codec of
`@neuraiproject/neurai-create-transaction` (new dependency), check that it
hashes to the txid the input spends, and finalize inputs without
`Psbt.finalizeInput`, which would parse it again. A version-3 transaction *to
sign* is refused with an explicit error: a PSBT has no field for its reference
inputs. The device firmware (uNeurai) must also parse version-3 previous
transactions before it can sign such inputs.

## Upgrading to 0.7.1

The runtime API is unchanged. The reset testnet guide now
records the new genesis, and Web Serial tests run on Node 20.

## Upgrading to 0.7.0

0.7.0 follows the address types of the Neurai node (Neurai-DePIN) and
`@neuraiproject/neurai-key` 5.

Breaking changes:

- **PQ addresses are encoded as `nc1p…` / `tnc1p…`.** `neuraiPQMainnet` /
  `neuraiPQTestnet` (and `getPQNetworkParams`) use the HRPs `nc` / `tnc`, so
  `publicKeyToAddress(…, { keyType: "pq" })`, `pqAddressFromPublicKey` and
  `getAddress()` return `nc1p…` / `tnc1p…`. The scriptPubKey (`5120<C>`) and the
  commitment did not change: funds on an old `nq1p…` / `tnq1p…` address are
  reachable through the re-encoded address.
- **`nq1…` / `tnq1…` is the strict ECDSA family now.** `decodeAddress` rejects
  the old witness-v1 `nq1p…` / `tnq1p…` form (with a hint), like the node, and
  so do `encodeDestinationScript`, `buildPSBT` and `buildUnsignedPQTransaction`.
- `isPQAddress` validates the address (Bech32m checksum, canonical HRP/version
  pair) instead of matching the `nq1` / `tnq1` prefix, and is true for every
  AuthScript family. It is deprecated in favour of `isWitnessAddress` /
  `getAddressFamily`. Base58 addresses that start with `NQ1…` are no longer
  misclassified.
- `buildPSBT` checks that an AuthScript destination belongs to the PSBT's chain
  (a testnet address in an `xna` PSBT throws) and estimates AuthScript outputs
  at 43 bytes.
- `pqAuthScriptSighash` throws for a sighash type other than `SIGHASH_ALL` and
  for version-3 transactions (it used to return a hash the device and node would
  not agree with); `buildUnsignedPQTransaction` and `signPqRawTransaction`
  reject strict v2/v3 prevouts and version-3 transactions.

Type declarations: `require` now gets CommonJS declarations
(`dist/index.d.cts`). Up to 0.6.1 it got the ESM `dist/index.d.ts`, and a
CommonJS project compiled with `moduleResolution` `node16` failed with TS1471.
bitcoinjs-lib only ships ESM declarations, so `dist/index.d.cts` imports its
types with a `resolution-mode` attribute: the declarations need TypeScript 5.3
or later.

Additions: `strictAuthScriptSighash` and `pqAuthScriptSighash({ witnessVersion })`,
`AUTHSCRIPT_FAMILIES`, `isWitnessAddress`, `getAddressFamily`,
`ecdsaAddressFromPublicKey`, `authScriptCommitment`, `ecdsaCommitment`,
`normalizeDeviceAuthScriptAddress`, `fromNeuraiKeyNetwork`, the strict PQ
params `neuraiPQStrictMainnet` / `neuraiPQStrictTestnet`, v3 PSBT finalization,
and the snake_case `auth_type` / `witness_script` fields of `get_address`, which
are now read (they used to be ignored).

### Testing against a node

`npm test` runs the unit tests (vectors from a Neurai-DePIN regtest node are in
`src/pq-address.fixtures.ts`). `src/node-regtest.integration.test.ts` is an
opt-in end-to-end check: set `NEURAI_REGTEST_CLI` to the `neurai-cli` command of
a regtest node that knows the `nc` / `pq` / `nq` families and it funds v1, v2
and v3 addresses derived by the library, signs spends with software keys
standing in for the device, and checks them with `testmempoolaccept`.


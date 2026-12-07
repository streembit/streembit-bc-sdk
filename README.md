# streembit-bc-sdk

## What this package is for

Streembit is a blockchain with the native asset SBRIT. To use it, a program has to do two things: create and sign transactions exactly as the Streembit node expects them, and talk to the network to read balances and history and to send the signed transactions. This package does both, so a wallet or an application does not have to implement either.

The first part, `streembit-bc-sdk`, is the wallet core: it creates the recovery phrase and the keys, derives addresses, builds transfers and contract calls, signs them, computes transaction ids and keeps the keys in an encrypted wallet file. A key and a signature belong to a signature scheme, named by a scheme name such as `secp256k1`; the SDK holds no signature algorithm itself and reaches the schemes by their name in the crypto package `streembit-bc-crypto`, so a new scheme is added there and not here. The second part, `streembit-bc-sdk/api`, is the network client: it reads the chain from a read mirror and submits signed transactions to the Accountable Node. The network client sends signed transactions and signatures only; keys and recovery phrases are never sent.

The Streembit node uses this same package to check what wallets produce, so what a wallet signs and what the node verifies come from one implementation. You need this package if you build a wallet, a service that sends or receives SBRIT, or any program that reads the chain. The command line wallet `streembit-bc-cli` is built on it and serves as a working example.

## Overview

The Streembit Blockchain SDK: the wallet core and the Accountable Node API client. One implementation of
every byte a wallet produces and the node verifies, used by the node, the CLI wallet, the Foundation's web
wallet and the desktop wallet.

- `streembit-bc-sdk`: key creation, HD derivation, addresses, transaction building, the signing preimage,
  the txid, signing with a key pair of any signature scheme, the encrypted wallet file and its metadata, and the
  block hash and creator block signature that the node and the read mirror verify.
- `streembit-bc-sdk/api`: the client of a read mirror's public HTTP API, for every read, and of the Accountable Node's, for the submission of signed transactions and the collection of multisig signatures.

Types and protocol constants come from `streembit-bc-types`; nothing is redeclared here. The signature schemes
come from `streembit-bc-crypto`. The node, the CLI and the wallets call the SDK only: it passes on the crypto
package's byte and text helpers and key strings, and translates between the shapes a transaction carries and
the plain shapes the crypto package takes.

Until the SDK is tested end to end, the two packages are taken from their folders beside this one
(`"streembit-bc-types": "file:../streembit-bc-types"`, `"streembit-bc-crypto": "file:../streembit-bc-crypto"`);
build each of them (`npm run build`) before `npm install` here.

## Installation

```bash
npm install streembit-bc-sdk
```

Node 26 or later is required, as in the other Streembit projects: the crypto package uses Node's built-in
`node:crypto`, and the noble and scure packages are ECMAScript modules required from CommonJS. The package runs in Node.js, in the CLI and in the NW.js desktop wallet; it does not run in a browser.

## Usage

```typescript
import { AssetId, SCHEME_SECP256K1 } from 'streembit-bc-types';
import { generateMnemonic, seedFromMnemonic, deriveFromSeed, buildTransferTx, signTransaction, txToString, createWalletFile, openWalletFile } from 'streembit-bc-sdk';
import { configureApi, configureReadApi, fetchStatus, fetchAccount, submitWithSequenceRetry } from 'streembit-bc-sdk/api';

// Keys: derive the seed once per session, then accounts from it.
const mnemonic = generateMnemonic();
const seed = seedFromMnemonic(mnemonic);
const account = deriveFromSeed(seed, SCHEME_SECP256K1, 0, 0);   // the key pair and its address: { keysecret, keysource, publickey, scheme, address }

// Wallet file (wallet.json version 1), stored wherever the wallet decides.
const file = await createWalletFile(mnemonic, 'Correct-Horse#2026', { network: 'devnet' });
const restored = await openWalletFile(file, 'Correct-Horse#2026');

// A transfer: chain id, version and the next sequence are read from the read mirror; the node receives the signed transaction only.
configureReadApi('https://mirror.example.org');      // required: every read goes here
configureApi('https://node.example.org');            // required: the signed transaction goes here
const status = await fetchStatus();
const info = await fetchAccount(account.address);
// Builds and signs with the given sequence; a signer is a key pair, and signTransaction refuses signers of which none controls tx.from
const signed = async (sequence: number) => txToString(await signTransaction(buildTransferTx({ chainId: status.chainId, version: status.version, from: account.address, to: 'S...', amount: '1.5', asset: AssetId.SBRIT, sequence }), [account]));
// Submits; when the mirror was behind and the node names another sequence, signs and submits once more with it
const { txid } = await submitWithSequenceRetry(info.sequence + 1, signed);
```

## Keys, signatures and schemes

The shapes are those of `streembit-bc-types`:

| Shape | Content |
|---|---|
| `SignerPublicKey` | a public key: `keysource`, `publickey` (one entry for each component of the scheme), `scheme` |
| `TxSignParam` | a key pair: a `SignerPublicKey` with its `keysecret` |
| `SignatureEnvelope` | a signature with the key that made it: a `SignerPublicKey` with `signature` and `signaturesource` |

```typescript
import { SCHEME_SECP256K1 } from 'streembit-bc-types';
import { createKeyPair, keyPairOf, sign, verify, isKeyPair, encodePublicKey, decodePublicKey, encodeSecret, decodeSecret } from 'streembit-bc-sdk';

const pair = createKeyPair(SCHEME_SECP256K1);         // a new key pair
const envelope = await sign(dataHex, pair);           // { keysource, publickey, scheme, signature, signaturesource }
const valid = verify(dataHex, envelope);              // true

const publicKeyString = encodePublicKey(pair);        // what a person handles: begins with P, carries its scheme
const secretString = encodeSecret(pair);              // what a person keeps: begins with S, carries its scheme
const secret = decodeSecret(secretString);            // { keysecret, scheme }, read once where the string comes in
const again = keyPairOf(secret.keysecret, secret.scheme);
```

- **Written forms.** The entries of `publickey` and `signature`, and `keysecret`, are Base32 in upper case
  without padding; the data to sign, hashes and transaction ids are lower-case hex. Any other spelling of the
  same bytes is refused, so a signed transaction has one written form and one transaction id.
- **Two strings hold a secret.** `keysecret` is the secret itself, a field of a key pair whose scheme is the
  field beside it; this is what the software keeps and what `sign` takes. The secret string a person keeps is
  longer and carries its scheme and a checksum; `decodeSecret` reads it once, where it comes in (an
  environment variable, a command line, a file).
- **Unresolved envelopes.** An envelope whose key is a location (`keysource: 'location'`) or whose signature is
  a hash (`signaturesource: 'hash'`) has to be resolved by the caller first: `verify` throws for it and
  `validateTransactionSignatures` answers that it is not resolved.
- **Schemes.** `secp256k1` is implemented. A scheme whose provider is not implemented in the crypto package
  yet, such as `secp256k1+ml-dsa-65`, is refused with a message that says so: `validateTransactionSignatures`
  answers "The signature scheme … is not implemented", and `isSchemeImplemented(scheme)` tells it beforehand.
  Which schemes a block accepts is the node's rule.

## Node address and read address

The API client calls two addresses, and both are required:

| Address | Set by | Calls |
|---|---|---|
| read | `configureReadApi(url)`, read back with `readApiBaseUrl()` | every read: `fetchStatus()`, `fetchAccount(address)`, `fetchTransactions(address)`, `fetchWalletTransactions(addresses)`, `fetchTransaction(txid)`, `fetchContract(cid)`, `fetchCell(key)`, `fetchPrice()`, `fetchTrades()` |
| node | `configureApi(url)`, read back with `apiBaseUrl()` | the submission of a signed transaction: `submitTransaction`, `submitWithSequenceRetry`; the faucet of a test network: `requestFaucet`; the multisig requests: `createMultisigRequest`, `fetchMultisigRequests`, `fetchMultisigRequest`, `sendMultisigSignature`, `submitMultisigRequest` |

The read address is a read mirror; the node address is the Accountable Node. No read of the chain is sent to
the node, and there is no fallback: a read while no read address is configured (or after `configureReadApi('')`) is refused
with the error "The read API address is required". An error the client raises itself (no answer, an answer that
is not JSON or lacks a field) names the address it called, "The node API at <url>" or "The read API at <url>";
an error answer keeps the server's own message.

`fetchTransaction(txid)` reads one transaction with the height of its block. It answers `null` while the mirror
does not have the transaction.

`fetchWalletTransactions(addresses, limit, before)` reads the history of a whole wallet in one request: the
transactions of the listed addresses merged, newest first, each transaction once, with the block height and
position of each, the fee it paid as the transaction carries it, and the mirror's height. Each transaction
carries `balanceChanges`, one row per listed address it touched: the `address`, its `role` (`sent`, `received`,
`contract` or `fee`) and the signed `change` of its balance, as the chain's state diff records them. `from`,
`to` and `amount` do not say what an address received from a contract or as the attester's fee; `balanceChanges`
does. It answers a page of up to 100 transactions and `next`, which is passed back as `before` for the page of
older ones. `fetchTransactions(address)` stays the history of one address.

`fetchCell(key)` reads one cell of the chain state by its key, built with `NSkey` of `streembit-bc-types`: a
validator's or an Accountable Node's record, for example. A record comes back as decoded JSON, any other cell
as text, with the mirror's height. It answers `null` while the mirror does not have the cell; a prefix the
mirror does not serve is the mirror's refusal, thrown as it came.

Sequence rule: a transaction is built from what the read address reports, the chain id, the version and the
account's sequence. The mirror can be a block or two behind the node, so the node may refuse the sequence and
name the one it expects (`ERR_INVALID_SEQUENCE`, `details.expected`); the transaction is then built and signed
again with that sequence and submitted once more. `submitWithSequenceRetry(sequence, signedTransaction)` does
both steps: it calls `signedTransaction` with the sequence to sign with, once, or twice when the node names
another one, and answers the node's result with the sequence the accepted transaction carries.

Faucet: `requestFaucet(address)` asks the Accountable Node of a test network for SBRIT to pay transaction fees
with, and answers `{ txid, status, amount }`. The request needs no signature. The faucet exists on the networks
of `FAUCET_NETWORKS`, `devnet` and `testnet`, only: `requestFaucet` reads the network from the read address
first, and on any other network it throws and sends nothing to the node. The node checks the network again and
is the judge; its refusals are thrown as they came: 403 on another network and on a validator, 400 for an
invalid address, for an address that holds the amount already, and while the node cannot pay.

Multisig: a contract call that needs several signatures is parked at the Accountable Node, which collects the
signatures and submits the transaction when the threshold is reached. The requests are kept by the node alone,
not on the chain, so all five calls go to the node address. `createMultisigRequest(unsignedTx, signature)`
parks the unsigned call with its sender's own signature (`getTxSignatures`); a sender has one open request and
it expires one hour after the transaction's timestamp. `fetchMultisigRequests(signer, status)` lists the
requests in which the public key is an authorised signer; `signer` is the public key, sent as one
`signer` value, its public key string (`encodePublicKey`), which carries its scheme. `fetchMultisigRequest(id)` reads one.
`sendMultisigSignature(id, signature)` uploads a signer's signature over the request's `unsignedTx`. The
answers of the create and the signature call carry `submission` when the threshold was reached: `submitted`
with the transaction id, `stale` (the sender's sequence moved, request again) or `failed`, which
`submitMultisigRequest(id)` retries. A transaction carries at most 3 signatures in Phase 1.

## Modules

| Module | Content |
|---|---|
| `encoding` | deterministic JSON and the little-endian numbers; the byte and text helpers of the crypto package passed on: hex, Base32, Base64, UTF-8, concat, random bytes. Reading is strict: `hexToBytes` accepts lower-case hex only, `base32ToBytes` and `base64ToBytes` only the text their writers write |
| `hashing` | Blake2b-256, SHA-256, RIPEMD-160, HASH160, double SHA-256, transaction salt |
| `base58` | Base58 and Base58Check with one or two version bytes |
| `address` | user and contract addresses (two version bytes, 32-byte Blake2b-256 payload, 52 characters, `SB…` and `CB…`), validation, `publicKeyOwnsAddress`; the Bitcoin address format check |
| `keys` | BIP39 mnemonic of 24 words (12 words are refused) and its seed; `deriveFromSeed(seed, scheme, account, index)` gives the key pair and address of a scheme. How a scheme derives its secret from the seed is the scheme's rule in the crypto package; the SDK gives the coin type 19640701 (for `secp256k1`: `m/44'/19640701'/<account>'/0/<index>`) |
| `signing` | signing and verifying for every scheme, through the crypto package: `createKeyPair`, `keyPairOf`, `sign`, `verify`, `isPublicKey`, `isKeyPair`, `publicKeyBytes`, `isSchemeImplemented`; every signature is made with the context string `streembit`, which a scheme without a context ignores |
| `utility` | the forms of a key outside the signing operations. The one string a person types, prints or keeps in a file, written and read by the crypto package: the public key string (`encodePublicKey`, `decodePublicKey`) and the secret string (`encodeSecret`, `decodeSecret`), each Base32 with its scheme and a checksum inside; the public key string is also the public key field of a contract statement; `samePublicKey`, the comparison of two stored keys |
| `transaction` | transfer and contract call builders, `serializeForSigning`, `computeTxId`, `validateAmount`; multisig: `getTxSignatures`, `signTransaction`, `combineTxWithSigs`, `validateTransactionSignatures`, `validateTransactionAddressOwnership`, `pendingTxId` |
| `block` | the block hash, the creator's block signature and its verification, the attestation hash |
| `statement` | signed off-chain contract statements: the canonical string, signing and verification with the signature envelope, the sale acceptance |
| `metadata` | the wallet file's record of handed-out addresses and labels |
| `walletfile` | wallet.json version 1: scrypt key derivation, AES-256-GCM, password policy; the sealed payload is `{mnemonic}`, a BIP39 mnemonic of 24 words (`createWalletFile`, `openWalletFile`, `changeWalletPassword`) |
| `api` | the API client of the read mirror and the Accountable Node (separate entry point) |

The wallet file carries its scrypt parameters, so a file written with any parameter set opens with any
client. `DEFAULT_SCRYPT_PARAMS` is N=2^17, r=8, p=1 (128 MiB), the OWASP minimum, and takes a few
hundred milliseconds on a desktop CPU. The derivation is synchronous; a page that must stay responsive
runs it in a Web Worker.

## Development

```bash
npm install
npm run type-check
npm run build        # tsc to dist/
npm test             # node:test through tsx
npm run vectors      # rewrites tests/wallet-vectors.json
```

`tests/wallet-vectors.json` holds the values the core must reproduce. `scripts/vectors.ts` writes them
for the scheme `secp256k1`, from implementations that share no code with `src/` or with the crypto package:
bip39, bip32 and tiny-secp256k1 for the keys and the ECDSA signatures (low-S), OpenSSL through `node:crypto`
for SHA-256, RIPEMD-160, scrypt and AES-256-GCM, blakejs for Blake2b, and a Base32 and a key string writer of
its own. A signature is randomised, so the tests verify signatures across the implementations and do not
compare them. The tests also check that the scheme names of `streembit-bc-types` and of the crypto package
are the same list.
Regenerate after a protocol change to addresses, the signing preimage, the
txid or the wallet file, review the diff, and update `src/` until `npm test` passes again. Never change
`src/` to match a wrong vector or a vector to match `src/`.

The dependencies that define bytes are pinned exactly in `package.json`; change a version only with a
green `npm test`.

## Licence

MIT. See [LICENSE](LICENSE).

# streembit-bc-sdk

## What this package is for

Streembit is a blockchain with the native asset SBRIT. To use it, a program has to do two things: create and sign transactions exactly as the Streembit node expects them, and talk to the network to read balances and history and to send the signed transactions. This package does both, so a wallet or an application does not have to implement either.

The first part, `streembit-bc-sdk`, is the wallet core: it creates the recovery phrase and the keys, derives addresses, builds transfers and contract calls, signs them, computes transaction ids and keeps the keys in an encrypted wallet file. A key and a signature belong to a signature scheme, named by a scheme name such as `ed25519+ml-dsa-65`; the SDK holds no signature algorithm itself and reaches the schemes by their name in the crypto package `streembit-bc-crypto`, so a new scheme is added there and not here. Which schemes are accepted is a rule of the protocol version, kept in `streembit-bc-types`: version 1 accepts `ed25519+ml-dsa-65` only, and the SDK signs and verifies with no other scheme. The second part, `streembit-bc-sdk/api`, is the network client: it reads the chain from a read mirror and submits signed transactions to the Accountable Node. The network client sends signed transactions and signatures only; keys and recovery phrases are never sent.

The Streembit node uses this same package to check what wallets produce, so what a wallet signs and what the node verifies come from one implementation. You need this package if you build a wallet, a service that sends or receives SBRIT, or any program that reads the chain. The command line wallet `streembit-bc-cli` is built on it and serves as a working example.

## Overview

The Streembit Blockchain SDK: the wallet core and the Accountable Node API client. One implementation of
every byte a wallet produces and the node verifies, used by the node, the CLI wallet, the Foundation's web
wallet and the desktop wallet.

- `streembit-bc-sdk`: key creation, HD derivation, addresses, transaction building, the signing preimage,
  the txid, signing with a key pair of a signature scheme the protocol version accepts, the encrypted wallet file and its metadata, and the
  block hash and creator block signature that the node and the read mirror verify.
- `streembit-bc-sdk/api`: the client of a read mirror's public HTTP API, for every read, and of the Accountable Node's, for the submission of signed transactions and the collection of multisig signatures.

Types and protocol constants come from `streembit-bc-types`; nothing is redeclared here. The signature schemes
come from `streembit-bc-crypto`. The node, the CLI and the wallets call the SDK only: it passes on the crypto
package's byte and text helpers and key strings, and translates between the shapes a transaction carries and
the plain shapes the crypto package takes.

## Installation

```bash
npm install streembit-bc-sdk
```

Node 26 or later is required, as in the other Streembit projects: the crypto package uses Node's built-in
`node:crypto`, and the noble and scure packages are ECMAScript modules required from CommonJS. The package runs in Node.js, in the CLI and in the NW.js desktop wallet; it does not run in a browser.

## Usage

```typescript
import { AssetId } from 'streembit-bc-types';
import { configureNetwork, generateMnemonic, seedFromMnemonic, deriveFromSeed, buildTransferTx, signTransaction, createWalletFile, openWalletFile } from 'streembit-bc-sdk';
import { configureApi, configureReadApi, fetchAccount, submitWithSequenceRetry } from 'streembit-bc-sdk/api';

// The network: the one thing a program states about the chain, once, at its start. The SDK works out the chain id,
// the protocol version and the signature schemes that version accepts; a program never handles a chain id or a
// version and never picks a scheme.
configureNetwork('devnet');

// Wallet file (wallet.json version 1), stored wherever the wallet decides. It records the scheme of the wallet's keys: ed25519+ml-dsa-65 for a new wallet.
const mnemonic = generateMnemonic();
const file = await createWalletFile(mnemonic, 'Correct-Horse#2026', { network: 'devnet' });
const restored = await openWalletFile(file, 'Correct-Horse#2026');

// Keys: derive the seed once per session, then accounts from it, with the scheme of the wallet file.
const seed = seedFromMnemonic(restored);
const account = deriveFromSeed(seed, file.scheme, 0, 0);   // the key pair and its address: { keysecret, keysource, publickey, scheme, address }

// A transfer: the chain id and the protocol version are those of the registered network, the next sequence is read from the read mirror; the node receives the signed transaction with the public keys and signatures of its signers.
configureReadApi('https://mirror.example.org');      // required: every read goes here
configureApi('https://node.example.org');            // required: the signed transaction goes here
const info = await fetchAccount(account.address);
// Builds and signs with the given sequence; a signer is a key pair, and signTransaction refuses signers of which none controls tx.from.
// It gives the submission: { transaction, detached }, the transaction with compact envelopes and the keys and signatures beside it
const signed = async (sequence: number) => signTransaction(buildTransferTx({ from: account.address, to: 'S...', amount: '1.5', asset: AssetId.SBRIT, sequence }), [account]);
// Submits; when the mirror was behind and the node names another sequence, signs and submits once more with it
const { txid } = await submitWithSequenceRetry(info.sequence + 1, signed);
```

### Amounts

An amount is a plain decimal string, as a transaction and the read API carry it. A client adds, compares and prints amounts with the SDK's functions and needs no decimal library of its own: the calculation is exact (`0.1 + 0.2` is `0.3`), a result has no exponent and no trailing zeros (`'0.00000001'`, never `'1e-8'`), and a string that is not a plain decimal (`'1e5'`, `'0x10'`, `'NaN'`, `' 1'`) is refused with `Not a decimal amount: <text>`.

```typescript
import { addAmounts, sumAmounts, compareAmounts, formatAmount, amountWithFee, balanceCovers } from 'streembit-bc-sdk';

addAmounts('0.1', '0.2');                  // '0.3'
sumAmounts(['142.5', '142.5', '0.01']);    // '285.01'
compareAmounts('1', '1.0');                // 0; -1 when the first is below, 1 when it is above
formatAmount('1.5');                       // '1.50000000', eight decimals for printing
amountWithFee('1.5');                      // '1.51': the amount plus the fee of a transaction
balanceCovers(info.balance, '1.5');        // true when the balance is not below the amount plus the fee
```

| Function | Gives |
|---|---|
| `addAmounts(a, b)`, `subtractAmounts(a, b)`, `sumAmounts(list)`, `negateAmount(a)` | the exact result; `sumAmounts([])` is `'0'` |
| `multiplyAmount(a, factor)`, `divideAmount(a, divisor)` | the result cut to eight decimals: what is beyond them is dropped, never rounded up; a division by zero throws |
| `compareAmounts(a, b)`, `isZeroAmount(a)`, `isNegativeAmount(a)`, `minAmount(a, b)`, `maxAmount(a, b)` | the comparison of the values, not of the texts |
| `formatAmount(a, decimals = 8)` | a fixed number of decimals for printing; more decimals than asked for are rounded half up |
| `amountWithFee(amount)`, `balanceCovers(balance, amount)` | the amount plus `SBRIT_FEE_AMOUNT`, and whether a balance covers it |
| `balanceShortfallText(balance, amount)` | the sentence for a user whose balance does not cover it: `Balance 1.5 SBRIT is below the amount plus fee of 1.51 SBRIT` |
| `buildContractCallTx`, `buildBootstrapCallTx` | take no amount and no asset: a contract call moves value only through the parameters of its method, so the builder writes amount `'0'` and asset SBRIT; the node refuses a contract call with another amount |
| `feeShortfallText(balance)` | the sentence for a balance below the fee of a transaction that moves no amount, a contract call: `Balance 0.005 SBRIT is below the fee of 0.01 SBRIT` |
| `isAmount(text, decimals = 8)` | whether a text is a plain decimal with at most that many decimals; never throws |
| `SBRIT_DECIMALS` | `8` |

`validateAmount(amount, { minAmount?, maxAmount? })` (module `transaction`) is the check of an amount a user typed and of the amount a transaction carries; the node checks a transfer and a fee with it. It is true for a plain decimal with at most eight decimals, above zero and within the given bounds, and false for everything else, also for what a decimal library would read: `'.5'`, `'1.'`, `'+1'`, `'1e2'`, `'0x10'`, `'Infinity'`, `'NaN'` and nine decimals.

## Keys, signatures and schemes

The shapes are those of `streembit-bc-types`:

| Shape | Content |
|---|---|
| `SignerPublicKey` | a public key: `keysource`, `publickey` (one entry for each component of the scheme), `scheme` |
| `TxSignParam` | a key pair: a `SignerPublicKey` with its `keysecret` |
| `SignatureEnvelope` | a signature with the key that made it: a `SignerPublicKey` with `signature` and `signaturesource` |

```typescript
import { SCHEME_ED25519_MLDSA65 } from 'streembit-bc-types';
import { createKeyPair, keyPairOf, sign, verify, isKeyPair, encodePublicKey, decodePublicKey, encodeSecret, decodeSecret } from 'streembit-bc-sdk';

const pair = createKeyPair(SCHEME_ED25519_MLDSA65);   // a new key pair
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
- **The compact form.** A transaction and a block header carry every envelope in the compact form:
  `keysource: 'location'` with one `publickey` entry, the signer's address, and `signaturesource: 'hash'` with
  one `signature` entry, the signature hash. The public key and the signature entries themselves travel beside
  the transaction, the set or the block as one `DetachedSignatures` of `streembit-bc-types`: the public keys by
  signer address, the signature entries by signature hash. Whoever sends a compact envelope sends its key and
  signatures with it; nothing is read from a stored key. The transaction id, the signing preimage and the block
  hash are those of the compact form.
- **Signature bytes and signature hash.** `createSignatureBytes(entries)` gives the deterministic JSON of the
  signature entries: the bytes a node keeps under `NSkey.signature(hash)`. `readSignatureBytes(bytes)` reads
  them back into the entries and throws for bytes that are not such a list. `signatureHash(entries)` is
  Blake2b-256 over those bytes, 64 lower-case hex characters, so the stored value and the hash come from the
  same bytes and no caller names their encoding.
- **Making the compact form.** `signTransaction` and `combineTxWithSigs` give a `TransactionSubmission`,
  `{ transaction, detached }`, and `signBlockAsCreator` gives `{ block, detached }`. `signTransaction` is the
  one way a transaction is signed, by a wallet and by the node alike: it refuses when no signer controls
  `tx.from`, for every type but the mint (`TxType.SBRIT_MINT`), whose `from` is the system mint address and
  which the Accountable Node's key signs. `signDetached(dataHex, key)` signs as `sign` does and gives
  `{ envelope, detached }` in one call, for an envelope that is not a transaction's: a set attestation. `detachEnvelope(envelope)`
  turns any full envelope, as `sign` gives it, into `{ envelope, detached }`; it keeps the envelope's other
  fields, so it serves a set attestation and a creator approval too. `mergeDetached(...parts)` makes one
  collection of several, for a block from its header and its transactions: the same content under an address or
  a hash is kept once, and two different contents under one address or one hash are refused, never replaced.
- **A collection holds exactly what its envelopes name.** Resolving reads the entries an envelope names and no
  other, so a collection with an entry beyond them would still resolve. `requireExactDetached(detached, envelopes)`
  refuses it: it throws unless the collection holds a key for the address and a list for the hash of every
  envelope, and nothing else. The envelopes are those of one transaction for a submission, of every transaction
  for a set, and of every transaction and the two header envelopes for a block.
- **Checking the compact form.** `resolveEnvelope(envelope, detached)` gives the full envelope and throws, with
  the reason, when the key or the signatures are not supplied, the key does not give the address the envelope
  names or the entries do not give the hash it names. `resolveTransaction(tx, detached)` applies the rules of
  the compact form (`validateCompactSignatures`: one user address and one hash in each envelope, the five
  fields, ascending order of scheme and address, no signer twice) and gives the resolved copy, its envelopes in
  the order of the keys. `validateTransactionSignatures` and `validateTransactionAddressOwnership` take that
  resolved copy; `verifyCreatorSignature(block, detached)` resolves the approval itself. The transaction id is
  never computed from a resolved copy.
- **Unresolved envelopes.** `verify` throws for a compact envelope and `validateTransactionSignatures` answers
  that it is not resolved. `sign`, `verify` and the contract statements work with the full envelope: they are
  neither a transaction nor a block.
- **Implemented schemes.** `secp256k1`, `secp256r1`, `ed25519`, `ml-dsa-65`, `secp256k1+ml-dsa-65` and
  `ed25519+ml-dsa-65` are implemented in the crypto package. A scheme that is not implemented yet, such as
  `ml-dsa-87`, is refused with a message that says so: `validateTransactionSignatures` answers "The signature
  scheme … is not implemented", and `isSchemeImplemented(scheme)` tells it beforehand.
- **Accepted schemes.** A protocol version accepts a list of schemes, `CHAIN_SCHEMES` of `streembit-bc-types`.
  Version 1 accepts `ed25519+ml-dsa-65` only: an Ed25519 key and an ML-DSA-65 key that sign together, so a key
  has two `publickey` entries and a signature two `signature` entries, and both have to verify. Nothing is signed
  and nothing verifies with a scheme the version does not accept, however valid the key and the signature are:
  `sign`, `signTransaction`, `getTxSignatures`, `signBlockAsCreator` and the statement signers throw "The
  signature scheme … is not accepted by protocol version 1", `verify` and `verifyCreatorSignature` answer
  `false`, and `validateTransactionSignatures` answers that text for the signature. A version without a list
  accepts no scheme. No function a program calls takes a version: the rule is applied inside the SDK. The functions that make no signature
  apply no such rule: `createKeyPair`, `keyPairOf`, `isKeyPair`, `isPublicKey`, the derivation of keys and
  addresses and the key strings work for every implemented scheme.

## The network of a program

A program states one thing about the chain: its network. It registers it once, and the SDK takes the chain id
from it (`NETWORK_CHAIN_IDS` of `streembit-bc-types`). The protocol version and the signature schemes it accepts
(`CHAIN_VERSION` and `CHAIN_SCHEMES`) do not depend on the network: the SDK works with one protocol version, so a
key is created and data is signed and verified without a network. No function of the SDK takes a chain id or a
protocol version for what it builds, and no program picks a signature scheme. None of the three is a
configuration value: they are written once, in `streembit-bc-types`, and no server decides them for a program.

**Where the chain id comes from**

| What is done | Where the chain id comes from |
|---|---|
| a transaction is built: `buildTransferTx`, `buildContractCallTx` | the registration; the builder writes it into the transaction |
| a statement is signed: `signContractStatement`, `signSaleAcceptance` | the registration; the signer writes it into the statement |
| a statement is verified: `verifyContractStatement`, `verifySaleAcceptance` | the statement carries it; one of another chain than the registered is refused |
| a contract address is made: `createContractAddress`, `encodeContractAddress` | the registration |
| the read mirror is asked for its status: `fetchStatus` | the mirror reports its own; one that differs from the registered is refused |
| a transaction or a block that exists is signed, validated or hashed | the transaction and the block header carry it |

**Where the protocol version comes from**

| What is done | Where the protocol version comes from |
|---|---|
| a transaction is built: `buildTransferTx`, `buildContractCallTx` | the protocol version of the SDK; the builder writes it into the transaction |
| a transaction that exists is signed or validated: `signTransaction`, `getTxSignatures`, `validateTransactionSignatures` | the transaction, `tx.version`, which the builder wrote |
| a block: `signBlockAsCreator`, `verifyCreatorSignature` | the block header, `block.header.version` |
| a wallet file is created: `createWalletFile`, `walletSchemeOf` | the protocol version of the SDK |
| any other data: `sign`, `verify`, and the contract statements built on them, `signContractStatement`, `verifyContractStatement`, `signSaleAcceptance`, `verifySaleAcceptance` | the protocol version of the SDK |

```typescript
import { CHAIN_ID } from 'streembit-bc-types';
import { configureNetwork, configuredNetwork, configuredChainId } from 'streembit-bc-sdk';

// one of these, once, at the start of the program:
configureNetwork('mainnet');                        // a user on mainnet states the network and nothing more
configureNetwork('devnet');                         // 'mainnet', 'testnet' or 'devnet': NETWORKS of streembit-bc-types
configureNetwork('devnet', CHAIN_ID.DEVNET_2);      // a developer or tester on the second chain of a network names it
configuredNetwork();                                // 'devnet'; an empty string while no network is registered
configuredChainId();                                // 5; 0 while no network is registered
```

- **The chain of a network.** A network has one chain or more: `NETWORK_CHAIN_IDS` lists mainnet 1, testnet 2
  and 3, devnet 4 and 5, so that developers and testers can run and select a second chain. The numbers are
  written once, by name, in `CHAIN_ID` of `streembit-bc-types`. `configureNetwork(network)` registers the first
  chain of the network; `configureNetwork(network, chainId)` registers the chain named. A chain id that is not in
  the list of that network is refused with "Unknown chain id … of <network>", and nothing is registered: a
  program with a wrong configuration can do nothing with the SDK.
- **What it does.** `configureNetwork(network)` states the network of the running program, and with it the chain
  id: the builders write that chain id into a transaction, the statement signers into a statement, and a contract
  address is made with it. It does not decide the signature scheme. A name that is not a network is refused with
  "Unknown network …", and states nothing.
- **Who calls it, and where.** The program calls it, never the SDK, once, at its start, at the place where it
  already knows its network. A network has no default in the SDK: a default network is the program's own choice.
  - The Streembit node calls it in its start-up configuration, `initNodeConfig` of `node/src/app/appstart.ts`,
    right after its configuration is loaded, with the network of that configuration. This covers the node itself
    and the bootstrap programs that start through the same function.
  - The read mirror calls it at its start.
  - A script that only creates and checks keys, or signs and verifies data that is not a transaction, needs none.
  - A wallet and a command line client call it at their start, with the network they run for: without it they
    build no transaction. They pass the same network to `createWalletFile`, which records it in the wallet file.
- **While no network is stated.** `buildTransferTx`, `buildContractCallTx`, `createContractAddress`,
  `encodeContractAddress`, the four statement functions, the two that verify included, and `fetchStatus` and
  `requestFaucet` of the API client throw "The network is required: state it once with configureNetwork. Nothing
  is built for an unknown network." A program that did not state its network is told so; it is never answered
  "not valid" for that reason, and nothing is built for a guessed chain. `createKeyPair`, `walletSchemeOf`,
  `sign` and `verify` need no network.
- **The read mirror reports, it does not decide.** A read mirror registers its network with the SDK as every
  program does, and `fetchStatus()` of the API client answers what the mirror reports about itself: its chain id,
  protocol version and network name, its height and its tip. That answer is information. No program builds from
  it: the chain id of a transaction is the one the program registered, and its version the SDK's. The SDK compares the
  mirror's chain id with the registered one, and a mirror of another chain is refused with "The read API at <url>:
  it serves chain id …; this program is registered for chain id …", so a program pointed at the mirror of another
  chain is told so and shows no balance of that chain as its own.
- **One network per process.** The stated network belongs to the process. A worker thread and a child process
  load the SDK again and state their network themselves if they build a transaction or a contract address or
  call a statement function; one that only signs, verifies or validates transactions or blocks needs none.

## One wallet in every client

The same recovery phrase gives the same keys, the same addresses and the same discovered addresses in every
client, because the three things that decide them are the SDK's and not the client's:

```typescript
import { walletSchemeOf, createWalletFile, openWalletFile, seedFromMnemonic, findWalletAccount, findWalletAddress } from 'streembit-bc-sdk';
import { discoverAddresses, nextWalletAddress, addWalletAccount, WalletRuleError } from 'streembit-bc-sdk/api';

const file = await createWalletFile(mnemonic, password, { network });        // network: 'mainnet', 'testnet' or 'devnet'. A new wallet, and a wallet restored from its phrase: file.scheme is walletSchemeOf()
const seed = seedFromMnemonic(await openWalletFile(file, password));
const found = await discoverAddresses(seed, file.scheme, file.metadata);     // { addresses, metadata }: the wallet stores found.metadata in its file
const sender = findWalletAccount(seed, file.scheme, found.metadata, address);  // the key pair of an address of the wallet, or null
const next = await nextWalletAddress(seed, file.scheme, found.metadata, 0);  // { address, metadata }: the next address of an opened account
const account = await addWalletAccount(seed, file.scheme, next.metadata);    // { address, metadata }: the next account, with its first address
```

- **The scheme of the wallet.** A wallet derives every key with one signature scheme, and its wallet file records
  it in the field `scheme`, beside `network`. The scheme of a new wallet is `walletSchemeOf()`, the scheme the
  protocol version accepts, today `ed25519+ml-dsa-65`; it does not depend on the network. No scheme is fixed in a
  client, so it changes with the table of `streembit-bc-types`. A recovery phrase carries no scheme, so a wallet
  restored from its phrase has `walletSchemeOf()` too, unless the client gives the scheme of the wallet:
  `createWalletFile(mnemonic, password, { network, scheme })`. A wallet file is created only with a scheme the
  protocol version accepts: any other scheme is refused with "The signature scheme … of the wallet is not accepted
  by protocol version 1", and a `network` that is not one of `mainnet`, `testnet` and `devnet` with "Unknown
  network …". A client reads the scheme from the file and never states one of its own. A
  file without a scheme, or with a scheme that is not implemented, is refused when it is opened.
- **Discovery.** `discoverAddresses(seed, scheme, metadata)` finds the used addresses of the wallet on the read
  address. An address is used when its balance is above 0 or its sequence is above 0. The accounts are scanned in
  their order, 0, 1, 2 and so on, until one has no used address; an account is scanned from address index 0 until
  `ADDRESS_GAP_LIMIT` (20) addresses in a row are unused beyond its highest used index and beyond the highest index
  the metadata tracks for it. It asks the mirror with the list read, `fetchAccounts`, so a discovery is one request
  in the normal case: an empty wallet, and a wallet opened from its file with nothing new on the chain, while it
  has up to `MAX_ACCOUNTS_QUERY` (100) addresses in play. That request carries every opened account to its last
  tracked index plus the gap limit and the first addresses of the next account, and its remaining room reads
  further ahead. A further request is made only when the answer shows a used address or a used account beyond what
  the request held (a wallet restored from its phrase with several used accounts), or for a wallet with more
  addresses in play than one request takes. How much is read never changes the answer. It answers the used addresses, each with its account index, address index, balance
  and sequence and without a secret, and the metadata with the tracked range of each account extended to its
  highest used address. The metadata given is not changed; the wallet stores the one returned.
- **The key pair of an address.** `findWalletAccount(seed, scheme, metadata, address)` gives the key pair of an
  address of the wallet with its account and address index, or `null` when the address is not the wallet's. It
  searches the accounts the metadata tracks, each up to its last tracked index plus the gap limit.
  `findWalletAddress` is the same search without the secret, for display and for the indexes of an address.
- **Accounts and addresses in sequence.** A wallet restored from its recovery phrase alone has to find every used
  address, so no client can make an account or an address that discovery would not find again. There are two
  operations and no other way to either; nobody, neither the user nor a client, names an account number to open.
  - `addWalletAccount(seed, scheme, metadata)` opens the next account, the one after the latest, and hands out its
    first address. It is refused while the latest account has no used address, so at most one account is empty
    and it is the last one.
  - `nextWalletAddress(seed, scheme, metadata, accountIndex)` hands out the next address of an opened account,
    which the user picks from the accounts of the wallet. It is refused for an account that is not opened, and
    when `ADDRESS_GAP_LIMIT` unused addresses already lie after the last used address of the account. A wallet
    with no used address gets the addresses 1 to 19 of account 0; address 0 is its own from the start.

  Both answer the address, with its account index, address index and public key and without a secret, and the
  metadata to store; the metadata given is not changed. A refusal is a `WalletRuleError` with `reason`
  (`account-not-used`, `account-not-opened` or `address-gap`) and `accountIndex`; a read that failed is an
  `ApiError`. Discovery is run when a wallet is opened or refreshed, not only when it is restored: an address
  handed out and not yet paid is listed once its payment has arrived.

  A restore from the phrase gives every account that holds or held funds, every used address and the balance. It
  does not give the labels of addresses, which are in the wallet file only, nor an empty last account, which
  `addWalletAccount` opens again with the same addresses.

## Node address and read address

The API client calls two addresses, and both are required:

| Address | Set by | Calls |
|---|---|---|
| read | `configureReadApi(url)`, read back with `readApiBaseUrl()` | every read: `fetchStatus()`, `fetchAccount(address)`, `fetchAccounts(addresses)`, `fetchTransactions(address)`, `fetchWalletTransactions(addresses)`, `fetchTransaction(txid)`, `fetchPublicKey(address)`, `fetchSignature(hash)`, `fetchTransactionSignatures(txid)`, `fetchContract(cid)`, `fetchCell(key)`, `fetchPrice()`, `fetchTrades()`, `fetchMintInfo()`; the address discovery of a wallet, `discoverAddresses(seed, scheme, metadata)`, and its next account and next address, `addWalletAccount` and `nextWalletAddress`, which read with `fetchAccounts` |
| node | `configureApi(url)`, read back with `apiBaseUrl()` | the submission of a signed transaction: `submitTransaction`, `submitWithSequenceRetry`; the faucet of a test network: `requestFaucet`; the multisig requests: `createMultisigRequest`, `fetchMultisigRequests`, `fetchMultisigRequest`, `sendMultisigSignature`, `submitMultisigRequest` |

The read address is a read mirror; the node address is the Accountable Node. No read of the chain is sent to
the node, and there is no fallback: a read while no read address is configured (or after `configureReadApi('')`) is refused
with the error "The read API address is required". An error the client raises itself (no answer, an answer that
is not JSON or lacks a field) names the address it called, "The node API at <url>" or "The read API at <url>";
an error answer keeps the server's own message.

`fetchAccounts(addresses)` reads the balance and the sequence of a list of addresses with the list read of the
mirror, `POST /api/v1/accounts/query`: one entry per address asked, in the order asked, a repeated address
included, and balance 0 and sequence 0 for an address the chain has not seen. One request takes up to
`MAX_ACCOUNTS_QUERY` (100) addresses, the mirror's own maximum; a longer list is split into requests of that
size, and an empty list is answered without a request. A client that sums the balances of a wallet uses it in
place of one `fetchAccount` per address. `nextWalletAddress` makes no request while the account has handed out
fewer than 20 addresses and one request otherwise; `addWalletAccount` makes one request per 100 addresses the
latest account has handed out. The mirror must have the list read: there is no fallback to one read per address.

`fetchTransaction(txid)` reads one transaction with the height of its block and its `fee`, the amount and the
asset the transaction paid. It answers `null` while the mirror does not have the transaction. The sender pays the
fee on top of the amount, for a transfer and for a contract call; a mint and the bootstrap transactions pay none,
and their record has no `fee`.

Public keys and signatures: a transaction carries the address of each signer and the hash of its signatures, and
the mirror answers what they stand for. Each of the three reads is one request, answers `null` while the mirror
does not have the record, and hands on nothing unchecked: an answer that fails its check is refused with an
`ApiError`, so a client shows and uses what it gets without a check of its own.

- `fetchPublicKey(address)` answers `{ address, publicKey, blockCount }`: the public key of the address, the key
  itself, and the height of the block that carried it first. The key gives the address asked.
- `fetchSignature(hash)` answers `{ hash, signature, blockCount }`: the signature entries of a signature hash, as an
  envelope of a transaction or a block header names it. The entries give the hash asked (`signatureHash`).
- `fetchTransactionSignatures(txid)` answers `{ txid, blockCount, position, transaction, signers }`: the transaction
  as the chain holds it, its envelopes compact, and one entry per signer, `{ address, publicKey, signatureHash,
  signature }`, in the order of its signature list. The transaction gives the id asked (`computeTxId`), the signers
  are those its envelopes name and no other (`requireExactDetached`), every key gives its address and every list its
  hash, and every signature verifies over the transaction (`resolveTransaction`, `validateTransactionSignatures`).

`fetchWalletTransactions(addresses, limit, before)` reads the history of a whole wallet in one request: the
transactions of the listed addresses merged, newest first, each transaction once, with the block height and
position of each, the fee it paid as the transaction carries it, and the mirror's height. Each transaction
carries `balanceChanges`, one row per listed address it touched: the `address`, its `role` (`sent`, `received`,
`contract` or `fee`) and the signed `change` of its balance, as the chain's state diff records them. `from`,
`to` and `amount` do not say what an address received from a contract or as the attester's fee; `balanceChanges`
does. It answers a page of up to 100 transactions and `next`, which is passed back as `before` for the page of
older ones. `fetchTransactions(address)` stays the history of one address, each transaction with its `fee` in
the same shape.

`fetchCell(key)` reads one cell of the chain state by its key, built with `NSkey` of `streembit-bc-types`: a
validator's or an Accountable Node's record, for example. A record comes back as decoded JSON, any other cell
as text, with the mirror's height. It answers `null` while the mirror does not have the cell; a prefix the
mirror does not serve is the mirror's refusal, thrown as it came.

Sequence rule: a transaction is built with the account's sequence the read address reports, and with the chain
id and the protocol version of the registered network. The mirror can be a block or two behind the node, so the node may refuse the sequence and
name the one it expects (`ERR_INVALID_SEQUENCE`, `details.expected`); the transaction is then built and signed
again with that sequence and submitted once more. `submitWithSequenceRetry(sequence, signedTransaction)` does
both steps: it calls `signedTransaction` with the sequence to sign with, once, or twice when the node names
another one, and answers the node's result with the sequence the accepted transaction carries.
`signedTransaction` gives the `TransactionSubmission` of `signTransaction`, and `submitTransaction(submission)`
sends it as deterministic JSON: the transaction with the public keys and signatures of its signers, every time.

Faucet: `requestFaucet(address)` asks the Accountable Node of a test network for SBRIT to pay transaction fees
with, and answers `{ txid, status, amount }`. The request needs no signature. The faucet exists on the networks
of `FAUCET_NETWORKS`, `devnet` and `testnet`, only: the network is the one the program registered with
`configureNetwork`, and on any other network `requestFaucet` throws and sends nothing to the node. The node checks the network again and
is the judge; its refusals are thrown as they came: 403 on another network and on a validator, 400 for an
invalid address, for an address that holds the amount already, and while the node cannot pay.

Multisig: a contract call that needs several signatures is parked at the Accountable Node, which collects the
signatures and submits the transaction when the threshold is reached. The requests are kept by the node alone,
not on the chain, so all five calls go to the node address. `createMultisigRequest(unsignedTx, signature)`
parks the unsigned call with its sender's own signature (`getTxSignatures`, which gives full envelopes: a request collects the keys and signatures themselves); a sender has one open request and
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
| `hashing` | Blake2b-256, SHA-256, RIPEMD-160, HASH160, double SHA-256, transaction salt; `isHashId(text)`, the check of the written form of a transaction id, a signature hash and a multisig request id: 64 lower-case hex characters, never throws |
| `base58` | Base58 and Base58Check with one or two version bytes |
| `address` | user and contract addresses (two version bytes, 32-byte Blake2b-256 payload, 52 characters, `SB…` and `CB…`), a contract address with the chain id of the registered network, validation, `publicKeyOwnsAddress`; the Bitcoin address format check |
| `keys` | BIP39 mnemonic of 24 words (12 words are refused) and its seed; `deriveFromSeed(seed, scheme, account, index)` gives the key pair and address of a scheme. How a scheme derives its secret from the seed is the scheme's rule in the crypto package; the SDK gives the coin type 19640701 (for `secp256k1`: `m/44'/19640701'/<account>'/0/<index>`; for `ed25519`, by SLIP-0010: `m/44'/19640701'/<account>'/0'/<index>'`, hardened at every level; for `ed25519+ml-dsa-65`: the Ed25519 key as for `ed25519`, and the seed of the ML-DSA-65 key from `m/44'/19640701'/<account>'/1'/<index>'`). `findWalletAccount` and `findWalletAddress`: the key pair, or the public key, of an address of the wallet |
| `detached` | the compact form of a signature envelope: `createSignatureBytes`, `readSignatureBytes`, `signatureHash`, `signDetached`, `detachEnvelope`, `resolveEnvelope`, `mergeDetached`, `requireExactDetached` |
| `signing` | signing and verifying through the crypto package: `createKeyPair`, `keyPairOf`, `sign`, `verify`, `isPublicKey`, `isKeyPair`, `publicKeyBytes`, `isSchemeImplemented`; the registration of the program, `configureNetwork(network, chainId?)`, `configuredNetwork` and `configuredChainId`, which give the chain id; `sign` and `verify` need no network; every signature is made with the context string `streembit`, which a scheme without a context ignores |
| `versioned` | internal, not exported: the registered network, its chain id and its protocol version, the rule of which schemes a version accepts, and the one place where a signature is made or verified. `signing`, `transaction`, `block`, `statement` and `walletfile` call it; a program reaches none of it |
| `utility` | the forms of a key outside the signing operations. The one string a person types, prints or keeps in a file, written and read by the crypto package: the public key string (`encodePublicKey`, `decodePublicKey`) and the secret string (`encodeSecret`, `decodeSecret`), each Base32 with its scheme and a checksum inside; the public key string is also the public key field of a contract statement; `samePublicKey`, the comparison of two stored keys |
| `transaction` | transfer and contract call builders, which write the chain id and the protocol version of the registered network, `serializeForSigning`, `computeTxId`, `validateAmount`; signing and multisig: `signTransaction` and `combineTxWithSigs`, which give the transaction with compact envelopes and its detached keys and signatures, `getTxSignatures`, `pendingTxId`; checking: `validateCompactSignatures`, `resolveTransaction`, and for the resolved copy `validateTransactionSignatures` and `validateTransactionAddressOwnership` |
| `amount` | amount arithmetic on decimal strings, exact and without a decimal library in the caller: `isAmount`, `addAmounts`, `subtractAmounts`, `sumAmounts`, `negateAmount`, `multiplyAmount`, `divideAmount`, `compareAmounts`, `isZeroAmount`, `isNegativeAmount`, `minAmount`, `maxAmount`, `formatAmount`, `amountWithFee`, `balanceCovers`, `balanceShortfallText`, `feeShortfallText`, `SBRIT_DECIMALS` |
| `block` | the block hash, the creator's block signature, a compact approval with its detached part, and its verification with that part, by the protocol version of the block header, the attestation hash |
| `statement` | signed off-chain contract statements: the canonical string, signing and verification with the signature envelope, the sale acceptance; signed with the chain id of the registered network, and verified for that network and chain |
| `metadata` | the wallet file's record of handed-out addresses and labels: reading it, and `withAddressLabel(metadata, address, label)` for a label. It hands out no address |
| `walletfile` | wallet.json version 1: scrypt key derivation, AES-256-GCM, password policy; the password is checked and derived from in its Unicode NFC form; the sealed payload is `{mnemonic}`, a BIP39 mnemonic of 24 words (`createWalletFile`, `openWalletFile`, `changeWalletPassword`); `PASSWORD_REQUIREMENTS`, the lines a client shows of what `validatePassword` asks; the file's `scheme` field is the signature scheme of the wallet's keys, `walletSchemeOf()` for a new wallet; a file is created only with a scheme the protocol version accepts |
| `api` | the API client of the read mirror and the Accountable Node, the checked reads of a public key, of the signatures of a signature hash and of a transaction with its signers, `fetchPublicKey`, `fetchSignature` and `fetchTransactionSignatures`, the address discovery of a wallet, `discoverAddresses`, and its next account and next address, `addWalletAccount` and `nextWalletAddress`; `walletHistoryEntries(record)`, the history entries of one transaction of a wallet's history: for each balance change the wallet address, send or receive, the amount without the fee, the fee when that address paid it, and the other party; the texts of an error for a user: `describeApiError(error)`, the message with the error code of the node or the mirror as `<message> [<code>]`, and `describeWalletRule(error)`, the plain sentence of a `WalletRuleError` with what lifts the rule and that nothing was changed; `fetchContract` gives the contract's `location` as a `ContractLocation` and refuses another value (separate entry point) |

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
npm run vectors      # rewrites tests/wallet-vectors.json and tests/block-vectors.json
```

`tests/wallet-vectors.json` holds the values the core must reproduce. `scripts/vectors.ts` writes them
for the scheme `secp256k1`, from implementations that share no code with `src/` or with the crypto package:
bip39, bip32 and tiny-secp256k1 for the keys and the ECDSA signatures (low-S), OpenSSL through `node:crypto`
for SHA-256 and RIPEMD-160, blakejs for Blake2b, and a Base32 and a key string writer of its own. The wallet
file tests check the SDK's own code, the password handed to the key derivation, the fields of the file and every
refusal, with a light key derivation setting; no test runs a full-strength derivation or re-tests scrypt or
AES-GCM, which are libraries with their own tests. The strength of a real wallet file, `DEFAULT_SCRYPT_PARAMS`,
is asserted as a value. A signature is randomised, so the tests verify signatures across the implementations and do not
compare them. For the scheme `ed25519` the script derives the secret of an address by SLIP-0010, written out on
the HMAC-SHA512 of `node:crypto`, and takes the public key and the signature from `@noble/curves`; the crypto
package derives with `@noble/hashes` and makes the key and the signature with `node:crypto`. An ed25519 signature
is deterministic, so its vectors hold the signature and the transaction id of a signed transfer. For the scheme
`ed25519+ml-dsa-65`, the one protocol version 1 accepts, the script takes the Ed25519 part as above, the seed of
the ML-DSA-65 key from bip32 and its public key and signature from `@noble/post-quantum`, and writes the key
strings with a writer of its own; an ML-DSA signature is hedged, so the tests verify the vector signatures in
the SDK and the SDK's signatures with `@noble/curves` and `@noble/post-quantum`. Every case that signs or verifies
is of this scheme; the `secp256k1` and `ed25519` sections stay for the keys, addresses, key strings, signing
preimages and transaction ids, and their signatures, valid as they are, are the cases the rule refuses. The script
also writes `tests/block-vectors.json`: the chain id of each block and transaction, the transaction ids, the
creator signature preimage, its hash, the block hash and the creator approval, each computed in the script
without the SDK's block code. The chain id of every vector is `CHAIN_ID.DEVNET_1`; no test and no script writes
a chain id as a number. `tests/network.test.ts` shows what the SDK does while no network is stated. The tests also check that
the scheme names of `streembit-bc-types` and of the crypto package are the same list.
Regenerate after a protocol change to addresses, the signing preimage, the
txid or the wallet file, review the diff, and update `src/` until `npm test` passes again. Never change
`src/` to match a wrong vector or a vector to match `src/`.

The dependencies that define bytes are pinned exactly in `package.json`; change a version only with a
green `npm test`.

## Licence

MIT. See [LICENSE](LICENSE).

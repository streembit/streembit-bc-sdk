
/**
 * Client of the public HTTP API of the read mirror and of the Accountable Node. Entry point: streembit-bc-sdk/api.
 *
 * The paths and response shapes are the public routes (node/src/api/rest/routes/public in the
 * blockchain repository), kept in one place so that a change is made here, and only here. Every response
 * is checked for the fields a wallet needs; a response of another shape is reported as an error instead
 * of producing a wrong transaction. The client carries only the calls a wallet makes today; a route is
 * added here with its first caller.
 *
 * Every read goes to the read address, a read mirror. No read goes to the Accountable Node:
 *
 *   GET  /api/v1/status                              -> { chainId, version, network, height }
 *   GET  /api/v1/accounts/:address                   -> { address, balance, sequence }
 *                                                       a valid address always answers; 0 and 0 when the
 *                                                       chain has not seen it
 *   GET  /api/v1/accounts/:address/transactions      -> { address, transactions: TransactionRecord[] }
 *                                                       newest first, ?limit= up to 50, default 20; each
 *                                                       with its fee { amount, asset } when it paid one
 *   GET  /api/v1/contracts/:cid                      -> { cid, codeHash, sandboxHash, location }
 *                                                       of the active version
 *   GET  /api/v1/transactions/:txid                  -> TransactionRecord with asset, blockCount and its
 *                                                       fee { amount, asset } when it paid one; 404 with
 *                                                       details { txid, height } while the mirror does not
 *                                                       have it: not in a block yet, or not mirrored yet
 *   POST /api/v1/transactions/query  (body: { addresses, limit, before }) -> { transactions: WalletTransactionRecord[], next, height }
 *                                                       the history of a whole wallet in one request: the
 *                                                       transactions of the listed addresses merged, newest
 *                                                       first, each transaction once, with balanceChanges: what it
 *                                                       did to each listed address ({ address, role,
 *                                                       change }); limit up to 100,
 *                                                       default 20; before is the next of the previous page.
 *                                                       A read sent as a POST because the address list of an
 *                                                       exchange does not fit a URL
 *   GET  /api/v1/cell?key=                           -> { key, value, height }: one cell of the chain state by
 *                                                       its key, a record's JSON decoded and any other cell
 *                                                       as text; the mirror serves the prefixes it allows
 *                                                       (403 otherwise); 404 with details { key, height }
 *                                                       while the mirror does not have the cell
 *   GET  /api/v1/accounts/:address/publickey         -> { address, publicKey, blockCount }: the public key of an
 *                                                       address, the key itself, with the height of the block
 *                                                       that carried it first; 404 with details { address,
 *                                                       height } while the mirror does not have it
 *   GET  /api/v1/signatures/:hash                    -> { hash, signature, blockCount }: the signature entries of
 *                                                       a signature hash, with the height of the block that
 *                                                       carried them first; 404 with details { hash, height }
 *                                                       while the mirror does not have them
 *   GET  /api/v1/transactions/:txid/signatures       -> { txid, blockCount, position, transaction, signers }: the
 *                                                       transaction as the chain holds it, its envelopes compact,
 *                                                       and one entry per signer, { address, publicKey,
 *                                                       signatureHash, signature }, in the order of its
 *                                                       signature list; 404 with details { txid, height } while
 *                                                       the mirror does not have it
 *   GET  /api/v1/market/price                        -> MarketPrice of the latest trade, a completed SBRIT
 *                                                       sale the Accountable Node settled; 404 with
 *                                                       details { height } while no trade exists
 *   GET  /api/v1/market/trades?limit=&before=        -> { trades: TradeRecord[], next, height }
 *                                                       newest first, limit up to 100, default 20;
 *                                                       before is the next of the previous page
 *   GET  /api/v1/mint                                -> MintInfo: the SBRIT minted so far, the time of the latest
 *                                                       mint and the scheduled time of the next, as date-times
 *
 * The Accountable Node receives the submission of a signed transaction:
 *
 *   POST /api/v1/transactions  (body: txToString(tx), canonical JSON) -> { txid, status }
 *                                                       200 status included: the engine wrote the block;
 *                                                       202 status pending: still processing when the
 *                                                       node's wait ended; 400 when rejected
 *
 * the request of a faucet grant, on the test networks only:
 *
 *   POST /api/v1/faucet  (body: { address }, canonical JSON) -> { txid, status, amount }
 *                                                       the node pays the amount from its own address to the
 *                                                       address; 200 status included, 202 status pending;
 *                                                       403 on any network other than devnet and testnet, and
 *                                                       on a validator; 400 for an invalid address, for one
 *                                                       that holds the amount already and while the node
 *                                                       cannot pay. requestFaucet reads the network from the
 *                                                       read address first and sends nothing to the node on
 *                                                       any other network
 *
 * and the collection of the signatures of a multisig contract call. The requests waiting for signatures are
 * kept by the Accountable Node alone, not on the chain, so a mirror cannot serve them: these five calls go to
 * the node address. Every POST body is canonical JSON, the node refuses any other with ERR_NONCANONICAL_JSON:
 *
 *   POST /api/v1/multisig  (body: { unsignedTx, signature })  -> { record, submission? }
 *                                                       parks an unsigned contract call with its sender's own
 *                                                       signature; one open request per sender, it expires one
 *                                                       hour after the transaction's timestamp
 *   GET  /api/v1/multisig?signer=<public key string>[&status=<status>]   -> { records: PendingMultisigTx[] }
 *                                                       the requests in which the key is an authorised signer; the
 *                                                       public key is written as its public key string
 *                                                       (encodePublicKey), which carries its scheme
 *   GET  /api/v1/multisig/:id                           -> { record }; 404 when unknown
 *   POST /api/v1/multisig/:id/signatures  (body: { signature }) -> { record, submission? }
 *   POST /api/v1/multisig/:id/submit  (body: {})        -> { record, submission }
 *                                                       the retry of a submission that failed
 *                                                       submission is present when the threshold was reached:
 *                                                       submitted, stale (request again) or failed (retry)
 *
 * Two addresses, both required. The read address (configureReadApi) is a read mirror; the node address
 * (configureApi) is the Accountable Node. There is no fallback from one to the other: a read while no read
 * address is configured is refused with an error, it is never sent to the node.
 *
 * Sequence rule: a transaction is built with the account's sequence the read address reports, and with the chain
 * id and the protocol version of the registered network. The mirror can be a block or two behind the node, so the node may refuse the
 * sequence (ERR_INVALID_SEQUENCE) and name the one it expects in details.expected: the transaction is then
 * built and signed again with that sequence and submitted once more. submitWithSequenceRetry does both steps.
 *
 * Public keys and signatures: a transaction carries the address of each signer and the hash of its signatures, and
 * the mirror answers the key and the signatures they stand for. The client hands on none of them unchecked:
 * fetchPublicKey answers a key that gives the address asked, fetchSignature a list that gives the hash asked, and
 * fetchTransactionSignatures a transaction whose id is the one asked and whose signatures verify with the keys
 * answered. An answer that fails its check is refused with an ApiError, as an answer of another shape is.
 *
 * Address discovery: discoverAddresses finds the used addresses of a wallet, the same way for every client: the
 * accounts in their order until one has no used address, each account until the gap limit of unused addresses in a
 * row. It asks with the list read of the mirror, fetchAccounts, up to MAX_ACCOUNTS_QUERY addresses in a request,
 * so a normal discovery is one request.
 *
 * Accounts and addresses of a wallet: addWalletAccount opens the next account and nextWalletAddress hands out the
 * next address of an opened account. They are the only way to either, and they refuse what discovery could not
 * find again: a new account while the latest one has no used address, and a new address while the gap limit of
 * unused addresses lies after the last used one. A wallet restored from its recovery phrase alone therefore finds
 * every used address. A refusal is a WalletRuleError.
 *
 * A browser wallet calls the API from another origin, so the node answers with CORS headers for the
 * origins in its rest.corsOrigins configuration (GET and POST with a JSON body, including the preflight),
 * and the read mirror answers its GET routes with Access-Control-Allow-Origin: *.
 *
 * fetch and AbortController only; runs in Node, in the browser and in NW.js.
 *
 * An error answer is { error: <ErrorCode>, message, details } with a 4xx or 5xx status. request() turns
 * it into an ApiError whose message is the server's message, code the server's error, details its details
 * and status the HTTP status. A request that did not reach the server, an answer that is not JSON or
 * an answer without a required field is an ApiError with an empty code, and its message names the address
 * it called: "the node API at <url>" or "the read API at <url>".
 */

import { ErrorCode, ContractLocation } from 'streembit-bc-types';
import type { StateDiffRole, ContractCallTransaction, Transaction, TransactionSignature, TransactionSubmission, DetachedSignatures, SignerPublicKey, SignatureScheme, PublicKeySource, SignatureSource, PendingMultisigTx, PendingMultisigStatus, PendingMultisigSignature, MultisigCreateRequest, MultisigSignatureUpload, MultisigSubmission, MultisigSignatureResponse, MultisigSubmitResponse } from 'streembit-bc-types';
import { encodeDeterministicJSON } from './encoding';
import { encodePublicKey } from './utility';
import { Dec } from './decimal';
import { addAmounts, isZeroAmount, isNegativeAmount } from './amount';
import { deriveAddressOnly } from './keys';
import { createUserAddress } from './address';
import { signatureHash, requireExactDetached } from './detached';
import { computeTxId, resolveTransaction, validateTransactionSignatures } from './transaction';
import { statedChainId, requireStatedNetwork } from './versioned';
import type { DerivedAddress, WalletAddress } from './keys';
import { ADDRESS_GAP_LIMIT, lastUsedIndex, trackedAccounts } from './metadata';
import type { WalletMetadata } from './metadata';


const ENDPOINTS = {
    status: () => '/api/v1/status',
    account: (address: string) => `/api/v1/accounts/${encodeURIComponent(address)}`,
    accountsQuery: () => '/api/v1/accounts/query',
    transactions: (address: string, limit: number) => `/api/v1/accounts/${encodeURIComponent(address)}/transactions?limit=${limit}`,
    transaction: (txid: string) => `/api/v1/transactions/${encodeURIComponent(txid)}`,
    transactionsQuery: () => '/api/v1/transactions/query',
    accountPublicKey: (address: string) => `/api/v1/accounts/${encodeURIComponent(address)}/publickey`,
    signature: (hash: string) => `/api/v1/signatures/${encodeURIComponent(hash)}`,
    transactionSignatures: (txid: string) => `/api/v1/transactions/${encodeURIComponent(txid)}/signatures`,
    contract: (cid: string) => `/api/v1/contracts/${encodeURIComponent(cid)}`,
    cell: (key: string) => `/api/v1/cell?key=${encodeURIComponent(key)}`,
    submit: () => '/api/v1/transactions',
    faucet: () => '/api/v1/faucet',
    multisig: (signer?: string, status?: string) => `/api/v1/multisig${signer ? `?signer=${encodeURIComponent(signer)}${status ? `&status=${encodeURIComponent(status)}` : ''}` : ''}`,
    multisigRequest: (id: string) => `/api/v1/multisig/${encodeURIComponent(id)}`,
    multisigSignatures: (id: string) => `/api/v1/multisig/${encodeURIComponent(id)}/signatures`,
    multisigSubmit: (id: string) => `/api/v1/multisig/${encodeURIComponent(id)}/submit`,
    price: () => '/api/v1/market/price',
    trades: (limit: number, before?: string) => `/api/v1/market/trades?limit=${limit}${before ? `&before=${encodeURIComponent(before)}` : ''}`,
    mint: () => '/api/v1/mint'
};

const REQUEST_TIMEOUT_MS = 10000;

/** The networks whose Accountable Node serves the faucet. requestFaucet sends nothing to the node on any other network. */
export const FAUCET_NETWORKS: readonly string[] = ['devnet', 'testnet'];

/**
 * What a read mirror reports about itself: the chain it serves, as it registered it, and how far it has read.
 * Information only. A program builds nothing from it: its own chain id, network and protocol version are those it
 * registered with configureNetwork.
 */
export interface ChainStatus {
    chainId: number;
    version: number;
    network: string;
    height: number;
    /** Hash of the tip block, '' on an empty chain; two addresses on the same chain report the same tip at the same height */
    tip: string;
}

export interface AccountInfo {
    address: string;
    /** decimal string */
    balance: string;
    /** the account's current sequence; the next transaction uses sequence + 1 */
    sequence: number;
}

export interface ContractMeta {
    cid: string;
    codeHash: string;
    sandboxHash: string;
    /** where the contract's code runs, one of ContractLocation; fetchContract refuses an answer with another value */
    location: ContractLocation;
}

export interface TransactionRecord {
    txid: string;
    type: string;
    from: string;
    to: string;
    amount: string;
    timestamp: number;
    method?: string;
    status?: string;
    /** the asset of the amount; carried by fetchTransaction */
    asset?: string;
    /** height of the block that holds the transaction; carried by fetchTransaction */
    blockCount?: number;
    /** the fee the transaction paid, as the transaction itself carries it; absent for a transaction that pays none (a mint, a bootstrap transaction) */
    fee?: WalletTransactionFee;
}

/** One transaction of a wallet's history, with the block that holds it: what fetchWalletTransactions delivers */
export interface WalletTransactionRecord {
    txid: string;
    type: string;
    from: string;
    to: string;
    /** decimal string */
    amount: string;
    asset: string;
    /** ms */
    timestamp: number;
    /** height of the block that holds the transaction */
    blockCount: number;
    /** position of the transaction in its block; blockCount and position order the history and form its paging cursor */
    position: number;
    /** the contract method of a contract call */
    method?: string;
    /** the fee the transaction paid, as the transaction itself carries it; absent for a transaction that pays none (a mint, a bootstrap transaction) */
    fee?: WalletTransactionFee;
    /** what the transaction did to each of the listed addresses it touched, one row per address; from, to and amount do not say it for an address a contract paid or for the attester's fee */
    balanceChanges: WalletBalanceChange[];
}

/** One balance change of a wallet address as a line of the wallet's history: what walletHistoryEntries gives */
export interface WalletHistoryEntry {
    /** the wallet address the change belongs to */
    walletAddress: string;
    /** send: the address gave value, or it is the sender and its amount is zero; receive: every other change */
    category: 'send' | 'receive';
    /** signed plain decimal string: the change of the address without the fee, e.g. "-1.5" for the sender of 1.5 and "1.5" for its recipient */
    amount: string;
    /** the fee this address paid for the transaction, as the transaction carries it (positive); absent for an address that paid none */
    fee?: string;
    /** the address on the other side: the transaction's recipient for a send, the wallet address itself for a receive */
    otherParty: string;
}

/**
 * The history entries of one transaction of a wallet: one entry for each balance change, in the mirror's order.
 * The sender's change holds the amount and the fee together; the fee is taken out of it and given beside it, when
 * it was paid in the transaction's asset. The sign of what remains decides between send and receive; a remainder
 * of zero is a send only for the sender, which is the sender's own change of a call that moved no value.
 * Labels, account indexes and the printed form of an amount are the client's.
 */
export function walletHistoryEntries(record: WalletTransactionRecord): WalletHistoryEntry[] {
    return record.balanceChanges.map(change => {
        const sent = change.role === 'sent';
        const fee = sent && record.fee && record.fee.asset === record.asset ? record.fee.amount : undefined;
        const amount = fee ? addAmounts(change.change, fee) : addAmounts(change.change, '0');
        const send = isZeroAmount(amount) ? sent : isNegativeAmount(amount);
        const entry: WalletHistoryEntry = { walletAddress: change.address, category: send ? 'send' : 'receive', amount, otherParty: send ? record.to : change.address };
        if (fee) entry.fee = fee;
        return entry;
    });
}

/** What a transaction did to one address, as the chain's state diff records it and the mirror keeps it */
export interface WalletBalanceChange {
    address: string;
    /** sent: the sender; received: the recipient of a transfer or a mint allocation; contract: any other account the transaction changed; fee: the attester credited the fee */
    role: StateDiffRole;
    /** signed decimal string: the balance after the transaction minus the balance before, e.g. "-1.51" for a sender (amount and fee) or "1.5" */
    change: string;
}

/**
 * The fee of a transaction, of one read by its id, of an address's history or of a wallet's history: the amount and
 * the asset. The sender pays it, on top of the amount, for a transfer and for a contract call, a multisig one
 * included; no other address pays, and the fee goes to the attester of the block. A mint and the bootstrap
 * transactions pay none.
 */
export interface WalletTransactionFee {
    /** decimal string */
    amount: string;
    asset: string;
}

export interface WalletTransactionsPage {
    /** newest first; a transaction between two of the listed addresses is here once */
    transactions: WalletTransactionRecord[];
    /** pass back as before for the next older page; null on the last page */
    next: string | null;
    /** the mirror's height. Streembit has no confirmations: a block is final when written, and a transaction the mirror has is final; blockCount says where it is */
    height: number;
}

/** The public key of an address, as fetchPublicKey answers it: the key gives the address */
export interface AccountPublicKey {
    address: string;
    /** the key itself, keysource 'key' */
    publicKey: SignerPublicKey;
    /** height of the block that carried the key first */
    blockCount: number;
}

/** The signature entries of a signature hash, as fetchSignature answers them: the entries give the hash */
export interface SignatureRecord {
    hash: string;
    /** the signature entries, in the order of their scheme */
    signature: string[];
    /** height of the block that carried the signatures first */
    blockCount: number;
}

/** One signer of a transaction: the address and the signature hash its envelope names, with the public key and the signatures they stand for */
export interface TransactionSigner {
    address: string;
    /** the key itself, keysource 'key' */
    publicKey: SignerPublicKey;
    signatureHash: string;
    /** the signature entries, in the order of their scheme */
    signature: string[];
}

/** A transaction with its signers, as fetchTransactionSignatures answers it: the transaction gives the txid and every signature verifies */
export interface TransactionSignatures {
    txid: string;
    /** height of the block that holds the transaction */
    blockCount: number;
    /** position of the transaction in its block */
    position: number;
    /** the transaction as the chain holds it, its envelopes in the compact form */
    transaction: Transaction;
    /** one entry per envelope of the transaction, in the order of its signature list */
    signers: TransactionSigner[];
}

/** One cell of the chain state as the mirror answers it */
export interface CellRecord {
    key: string;
    /** The decoded JSON of a record, or the text of any other cell */
    value: unknown;
    /** The mirror's height when it answered */
    height: number;
}

export interface SubmitResult {
    txid: string;
    /** included: the engine wrote the block (200); pending: still processing when the node's wait ended (202) */
    status: 'included' | 'pending';
}

/** The answer of requestFaucet: the node's transfer to the address, and the amount it pays */
export interface FaucetResult extends SubmitResult {
    /** decimal string, the amount of the grant */
    amount: string;
}

/** The answer of submitWithSequenceRetry: the node's answer, with the sequence the accepted transaction carries */
export interface SequencedSubmitResult extends SubmitResult {
    /** the sequence of the transaction the node accepted */
    sequence: number;
    /** true when the node refused the first sequence and the transaction was signed and submitted again with the one it named */
    resubmitted: boolean;
}

/**
 * The latest completed trade. price is the seller's stated USD price of one SBRIT, information only; the
 * agreed price is expectedSats satoshi for amount SBRIT.
 */
export interface MarketPrice {
    currency: string;
    /** decimal string, USD per SBRIT as the seller stated it */
    price: string;
    /** count of all completed trades */
    trades: number;
    /** ISO time the latest trade closed */
    updated: string;
    /** SBRIT decimal string */
    amount: string;
    expectedSats: number;
    /** decimal string */
    satsPerSbrit: string;
    saleId: string;
    /** block height of the latest trade */
    tradeHeight: number;
    /** the mirror's height */
    height: number;
}

/**
 * The SBRIT minted on the chain and the mint times, each a date-time in ISO 8601, UTC. nextMintTime is the scheduled
 * end of the first mint slot that has not ended; the mint follows when the Accountable Node submits it.
 */
export interface MintInfo {
    /** SBRIT decimal string: the total minted so far */
    totalMinted: string;
    /** SBRIT decimal string: the maximum supply, at which issuance ends */
    maxSupply: string;
    /** the time of the latest mint transaction, null before the first mint */
    lastMintTime: string | null;
    /** null while no mint rules are published */
    nextMintTime: string | null;
    /** the length of a mint slot in milliseconds, null while no mint rules are published */
    intervalMilliSeconds: number | null;
    /** the mirror's height */
    height: number;
}

/** One completed trade. usdPriceOfSbrit is the seller's statement, information only. */
export interface TradeRecord {
    saleId: string;
    /** the external-payment contract address */
    cid: string;
    seller: string;
    buyer: string;
    /** SBRIT decimal string */
    amount: string;
    expectedSats: number;
    /** decimal string */
    satsPerSbrit: string;
    /** decimal string */
    usdPriceOfSbrit: string;
    /** ms, when the sale closed */
    closedAt: number;
    /** block height of the trade */
    height: number;
}

export interface TradesPage {
    /** newest first */
    trades: TradeRecord[];
    /** pass back as before for the next older page; null on the last page */
    next: string | null;
    /** the mirror's height */
    height: number;
}

export class ApiError extends Error {
    /** HTTP status of the answer; 0 when the request did not reach the node. */
    public readonly status: number;
    /** The node's error code, an ErrorCode name such as ERR_INSUFFICIENT_BALANCE; empty when the node sent none. */
    public readonly code: string;
    /** The node's details object, when it sent one. */
    public readonly details: unknown;

    constructor(message: string, status = 0, code = '', details?: unknown) {
        super(message);
        this.name = 'ApiError';
        this.status = status;
        this.code = code;
        this.details = details;
    }
}

/**
 * An error of a read or a submission as a user should read it: the message of the mirror or the node with its error
 * code for reference, '<message> [<code>]', or the message alone when there is no code. Any other error gives its
 * message, and a value that is not an error its text.
 */
export function describeApiError(error: unknown): string {
    if (error instanceof ApiError) {
        return error.code ? `${error.message} [${error.code}]` : error.message;
    }
    return error instanceof Error ? error.message : String(error);
}

/** Which address a call goes to: the read address for every read, the Accountable Node for the submission of a transaction. */
type ApiAddress = 'node' | 'read';

let nodeUrl = '';
let readUrl = '';

function trimUrl(url: string): string {
    return String(url || '').replace(/\/+$/, '');
}

/** Base URL of the node API, without a trailing slash: the Accountable Node, which receives signed transactions and nothing else. */
export function configureApi(url: string): void {
    nodeUrl = trimUrl(url);
}

/** Base URL of the read API (a read mirror), without a trailing slash. Required: every read goes there, and a read while it is not set is refused. */
export function configureReadApi(url: string): void {
    readUrl = trimUrl(url);
}

/** The node address. */
export function apiBaseUrl(): string {
    return nodeUrl;
}

/** The read address; an empty string while none is configured. */
export function readApiBaseUrl(): string {
    return readUrl;
}

/** "The node API at <url>" or "The read API at <url>", for the messages of the errors the client raises itself. */
function describeAddress(from: ApiAddress): string {
    return from === 'read' ? `The read API at ${readUrl}` : `The node API at ${nodeUrl}`;
}

async function request<T>(from: ApiAddress, path: string, init: RequestInit, check: (body: unknown) => T): Promise<T> {
    // No fallback between the two addresses: a read without a read address is an error, it is never sent to the node
    const baseUrl = from === 'read' ? readUrl : nodeUrl;
    if (!baseUrl) {
        throw new ApiError(from === 'read' ? 'The read API address is required: set it with configureReadApi. A read is never sent to the Accountable Node.' : 'The node API address is required: set it with configureApi.');
    }
    const where = describeAddress(from);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    let response: Response;
    try {
        response = await fetch(baseUrl + path, { ...init, signal: controller.signal, headers: { Accept: 'application/json', ...(init.headers ?? {}) } });
    } catch (err) {
        throw new ApiError(`${where} did not answer: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
        clearTimeout(timer);
    }
    let body: unknown = null;
    const text = await response.text();
    if (text) {
        try {
            body = JSON.parse(text);
        } catch {
            throw new ApiError(`${where} returned a response that is not JSON (HTTP ${response.status})`, response.status);
        }
    }
    if (!response.ok) {
        const code = isRecord(body) && typeof body.error === 'string' ? body.error : '';
        const text = isRecord(body) && typeof body.message === 'string' && body.message ? body.message : code || `HTTP ${response.status}`;
        const details = isRecord(body) ? body.details : undefined;
        throw new ApiError(text, response.status, code, details);
    }
    try {
        return check(body);
    } catch (err) {
        // a response of another shape: the check's message, with the address that answered it
        if (err instanceof ApiError && !err.code) throw new ApiError(`${where}: ${err.message}`, response.status);
        throw err;
    }
}

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function expectString(body: Record<string, unknown>, field: string, where: string): string {
    const value = body[field];
    if (typeof value !== 'string') {
        throw new ApiError(`The response for ${where} has no "${field}" field`);
    }
    return value;
}

function expectNumber(body: Record<string, unknown>, field: string, where: string): number {
    const value = body[field];
    if (typeof value !== 'number' || !Number.isFinite(value)) {
        throw new ApiError(`The response for ${where} has no numeric "${field}" field`);
    }
    return value;
}

const BALANCE_CHANGE_ROLES: readonly string[] = ['sent', 'received', 'contract', 'fee'] satisfies StateDiffRole[];

/** The balance changes of one transaction of the wallet history answer: one row per listed address the transaction touched */
/**
 * The fee of a transaction record, as the mirror answers it: the fee the transaction paid, never a constant of the
 * client. A record without a fee has none here either; a fee without its amount or its asset is refused, so a fee
 * that cannot be read is never shown as no fee.
 */
function feeOf(item: Record<string, unknown>, where: string): WalletTransactionFee | undefined {
    if (item.fee === undefined || item.fee === null) return undefined;
    if (!isRecord(item.fee)) throw new ApiError(`The response for ${where} holds a fee that is not an object`);
    return { amount: expectString(item.fee, 'amount', `${where} fee`), asset: expectString(item.fee, 'asset', `${where} fee`) };
}

function balanceChangesOf(item: Record<string, unknown>): WalletBalanceChange[] {
    const list = item.balanceChanges;
    if (!Array.isArray(list) || list.length === 0) throw new ApiError('The response for wallet transactions has no "balanceChanges" list');
    return list.map(row => {
        if (!isRecord(row)) throw new ApiError('The wallet transactions response holds a balance change that is not an object');
        const role = expectString(row, 'role', 'wallet transactions balanceChanges');
        const change = expectString(row, 'change', 'wallet transactions balanceChanges');
        if (!BALANCE_CHANGE_ROLES.includes(role)) throw new ApiError(`The wallet transactions response holds a balance change with the unknown role "${role}"`);
        if (!/^-?\d+(\.\d+)?$/.test(change)) throw new ApiError(`The wallet transactions response holds a balance change that is not a decimal amount: "${change}"`);
        return { address: expectString(row, 'address', 'wallet transactions balanceChanges'), role: role as StateDiffRole, change };
    });
}

/**
 * The status of the read mirror: the chain id, protocol version and network name it registered, its height and
 * its tip. The mirror reports them; it does not decide them for the program. The chain id is compared with the one
 * this program registered with configureNetwork: a mirror of another chain is refused with an ApiError, so no
 * balance or history of another chain is taken for this one. Throws while no network is stated.
 */
export async function fetchStatus(): Promise<ChainStatus> {
    const registered = statedChainId();
    return request('read', ENDPOINTS.status(), { method: 'GET' }, body => {
        if (!isRecord(body)) throw new ApiError('The status response is not an object');
        const chainId = expectNumber(body, 'chainId', 'status');
        if (chainId !== registered) {
            throw new ApiError(`it serves chain id ${chainId}; this program is registered for chain id ${registered} (${requireStatedNetwork()}). Nothing of that chain is read.`);
        }
        return {
            chainId,
            version: expectNumber(body, 'version', 'status'),
            network: expectString(body, 'network', 'status'),
            height: typeof body.height === 'number' ? body.height : 0,
            tip: typeof body.tip === 'string' ? body.tip : ''
        };
    });
}

/**
 * Balance and current sequence of an address; an unknown address is answered as balance 0, sequence 0. From
 * the read address, also for the sequence of a transaction being built (see the sequence rule above).
 */
export function fetchAccount(address: string): Promise<AccountInfo> {
    return request('read', ENDPOINTS.account(address), { method: 'GET' }, body => {
        if (!isRecord(body)) throw new ApiError('The account response is not an object');
        return {
            address: typeof body.address === 'string' ? body.address : address,
            balance: expectString(body, 'balance', 'account'),
            sequence: expectNumber(body, 'sequence', 'account')
        };
    });
}

/** The most addresses one list read of the mirror takes: the mirror's constant of the same name, the same on every mirror. fetchAccounts splits a longer list by it. */
export const MAX_ACCOUNTS_QUERY = 100;

/**
 * Balance and current sequence of a list of addresses, in the order asked and one entry per address asked, a
 * repeated address included; an unknown address is answered as balance 0, sequence 0. From the read address, with
 * the list read of the mirror: one request for up to MAX_ACCOUNTS_QUERY addresses, a longer list in several, one
 * after another. An empty list is answered empty without a request. The one-address read is fetchAccount.
 */
export async function fetchAccounts(addresses: string[]): Promise<AccountInfo[]> {
    const result: AccountInfo[] = [];
    for (let start = 0; start < addresses.length; start += MAX_ACCOUNTS_QUERY) {
        const asked = addresses.slice(start, start + MAX_ACCOUNTS_QUERY);
        result.push(...await request('read', ENDPOINTS.accountsQuery(), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ addresses: asked }) }, body => {
            if (!isRecord(body) || !Array.isArray(body.accounts)) throw new ApiError('The accounts response has no "accounts" list');
            if (body.accounts.length !== asked.length) throw new ApiError(`The accounts response holds ${body.accounts.length} accounts for ${asked.length} addresses`);
            return body.accounts.map((item, i) => {
                if (!isRecord(item)) throw new ApiError('The accounts response holds an account that is not an object');
                if (item.address !== asked[i]) throw new ApiError(`The accounts response holds the address "${String(item.address)}" where ${asked[i]} was asked`);
                return { address: asked[i], balance: expectString(item, 'balance', 'accounts'), sequence: expectNumber(item, 'sequence', 'accounts') };
            });
        }));
    }
    return result;
}

/** An address is used when its balance is above 0 or its sequence is above 0. */
function isUsed(info: { balance: string; sequence: number }): boolean {
    return new Dec(info.balance).gt(0) || info.sequence > 0;
}

/** A used address of a wallet, as discoverAddresses found it: the public key and the address, where it is derived, and what the read address reported */
export interface DiscoveredAddress extends DerivedAddress {
    accountIndex: number;
    addressIndex: number;
    /** decimal string */
    balance: string;
    /** the account's current sequence */
    sequence: number;
}

/** The answer of discoverAddresses */
export interface DiscoveryResult {
    /** the used addresses, in the order of their account index, then of their address index */
    addresses: DiscoveredAddress[];
    /** the metadata given, with the tracked range of each account extended to its highest used address; the wallet stores it in its file */
    metadata: WalletMetadata;
}

/**
 * The used addresses of a wallet, found on the read address. The one discovery of every client: the same seed and
 * scheme give the same addresses, whichever client asks.
 *
 * An address is used when its balance is above 0 or its sequence is above 0. Accounts are scanned in their order,
 * 0, 1, 2 and so on, and the scan ends at the first account that has no used address. An account is scanned from
 * address index 0 until ADDRESS_GAP_LIMIT addresses in a row are unused beyond its highest used index and beyond
 * the highest index the metadata tracks for it. That rule decides the answer; how much is read does not.
 *
 * The mirror is asked with the list read (fetchAccounts), and a normal discovery is one request: it carries every
 * opened account up to its last tracked index plus the gap limit and the first addresses of the account after the
 * latest, and the room left in the request reads further ahead in those accounts. A further request is made only
 * when an answer shows a used address so far out, or a used account so far on, that the rule needs addresses the
 * request did not hold: a wallet restored from its phrase with several used accounts, or one with more addresses
 * than a request takes.
 * @param seed The wallet's seed (seedFromMnemonic)
 * @param scheme The scheme of the wallet's keys, the scheme field of its wallet file
 * @param metadata The metadata of the wallet file, when the wallet has one; it is not changed
 * @returns The used addresses, and the metadata to store: a used address is tracked from then on
 */
export async function discoverAddresses(seed: Uint8Array, scheme: SignatureScheme, metadata?: WalletMetadata): Promise<DiscoveryResult> {
    /** What was read of each account so far: the addresses from index 0 on, without a hole */
    const read: Array<Array<DerivedAddress & AccountInfo>> = [];
    const opened = trackedAccounts(metadata);
    const latestOpened = opened[opened.length - 1];

    /** The scan of an account over what was read of it: its highest used index by the rule, and the last index the rule needs read */
    const scan = (accountIndex: number): { highestUsed: number; needed: number } => {
        const tracked = lastUsedIndex(metadata, accountIndex);
        const entries = read[accountIndex] || [];
        let highestUsed = -1;
        for (let addressIndex = 0; addressIndex < entries.length && addressIndex <= Math.max(highestUsed, tracked) + ADDRESS_GAP_LIMIT; addressIndex++) {
            if (isUsed(entries[addressIndex])) {
                highestUsed = addressIndex;
            }
        }
        return { highestUsed, needed: Math.max(highestUsed, tracked) + ADDRESS_GAP_LIMIT };
    };

    for (;;) {
        // The addresses the rule needs and that are not read yet, account by account: the opened accounts and the one
        // after the latest in any case, a further account once the one before it has a used address
        const wanted: Array<{ accountIndex: number; addressIndex: number }> = [];
        const ahead: Array<{ accountIndex: number; next: number }> = [];
        for (let accountIndex = 0; ; accountIndex++) {
            const { highestUsed, needed } = scan(accountIndex);
            const from = (read[accountIndex] || []).length;
            for (let addressIndex = from; addressIndex <= needed; addressIndex++) {
                wanted.push({ accountIndex, addressIndex });
            }
            const complete = from > needed;
            if (!complete) {
                ahead.push({ accountIndex, next: needed + 1 });
            }
            if ((complete && highestUsed < 0) || (highestUsed < 0 && accountIndex > latestOpened)) {
                break;
            }
        }
        if (wanted.length === 0) {
            break;
        }
        // The room left in a single request reads further ahead, in turn over the accounts that are asked about
        const room = Math.max(0, MAX_ACCOUNTS_QUERY - wanted.length);
        for (let i = 0; i < room; i++) {
            const account = ahead[i % ahead.length];
            wanted.push({ accountIndex: account.accountIndex, addressIndex: account.next++ });
        }
        wanted.sort((a, b) => a.accountIndex - b.accountIndex || a.addressIndex - b.addressIndex);
        const derived = wanted.map(({ accountIndex, addressIndex }) => deriveAddressOnly(seed, scheme, accountIndex, addressIndex));
        const infos = await fetchAccounts(derived.map(entry => entry.address));
        wanted.forEach(({ accountIndex }, i) => {
            (read[accountIndex] ||= []).push({ ...derived[i], balance: infos[i].balance, sequence: infos[i].sequence });
        });
    }

    const addresses: DiscoveredAddress[] = [];
    const lastUsedAddress: { [accountIndex: number]: number } = { ...(metadata?.lastUsedAddress || {}) };
    for (let accountIndex = 0; ; accountIndex++) {
        const tracked = lastUsedIndex(metadata, accountIndex);
        const { highestUsed, needed } = scan(accountIndex);
        (read[accountIndex] || []).slice(0, needed + 1).forEach((entry, addressIndex) => {
            if (isUsed(entry) && addressIndex <= highestUsed) {
                addresses.push({ keysource: entry.keysource, publickey: entry.publickey, scheme: entry.scheme, address: entry.address, accountIndex, addressIndex, balance: entry.balance, sequence: entry.sequence });
            }
        });
        if (highestUsed < 0) {
            break;
        }
        if (highestUsed > tracked) {
            lastUsedAddress[accountIndex] = highestUsed;
        }
    }
    const updated: WalletMetadata = { ...(metadata || {}) };
    if (Object.keys(lastUsedAddress).length > 0) {
        updated.lastUsedAddress = lastUsedAddress;
    }
    return { addresses, metadata: updated };
}

/** Why addWalletAccount or nextWalletAddress refused */
export type WalletRuleReason = 'account-not-used' | 'account-not-opened' | 'address-gap';

/**
 * A refusal of addWalletAccount or nextWalletAddress by a rule of the wallet. Nothing was handed out and the
 * metadata is as it was. A read that failed is an ApiError, not this.
 */
export class WalletRuleError extends Error {
    public readonly reason: WalletRuleReason;
    /** The account the rule was applied to: the latest account for account-not-used, the account asked for otherwise. */
    public readonly accountIndex: number;

    constructor(message: string, reason: WalletRuleReason, accountIndex: number) {
        super(message);
        this.name = 'WalletRuleError';
        this.reason = reason;
        this.accountIndex = accountIndex;
    }
}

/**
 * A refusal by a rule of the wallet as a user should read it: what the rule found, what lifts it, and that nothing
 * was changed. A client puts its own word before it, if it has one.
 */
export function describeWalletRule(error: WalletRuleError): string {
    if (error.reason === 'address-gap') {
        return `Account ${error.accountIndex} already has ${ADDRESS_GAP_LIMIT} addresses that wait for a payment. A new address can be made after one of them has been paid. No address was made.`;
    }
    if (error.reason === 'account-not-used') {
        return `Account ${error.accountIndex}, the latest account, has not received a payment yet. A new account can be added after it has. No account was added.`;
    }
    return `${error.message}. Nothing was changed.`;
}

/** A new address of a wallet with the metadata that records it; the wallet stores the metadata in its file */
export interface NewWalletAddress {
    /** the public key and the address, with its account and address index; no secret */
    address: WalletAddress;
    metadata: WalletMetadata;
}

/** Whether the mirror reports one of the addresses of an account, from one index to another, as used; one list read. */
async function anyUsed(seed: Uint8Array, scheme: SignatureScheme, accountIndex: number, from: number, to: number): Promise<boolean> {
    const addresses: string[] = [];
    for (let addressIndex = from; addressIndex <= to; addressIndex++) {
        addresses.push(deriveAddressOnly(seed, scheme, accountIndex, addressIndex).address);
    }
    return (await fetchAccounts(addresses)).some(isUsed);
}

/** The highest address index handed out for an opened account; index 0 of an account is handed out when the account is opened. */
function lastHandedOut(metadata: WalletMetadata | undefined, accountIndex: number): number {
    return Math.max(0, lastUsedIndex(metadata, accountIndex));
}

function handOut(seed: Uint8Array, scheme: SignatureScheme, metadata: WalletMetadata | undefined, accountIndex: number, addressIndex: number): NewWalletAddress {
    return {
        address: { ...deriveAddressOnly(seed, scheme, accountIndex, addressIndex), accountIndex, addressIndex },
        metadata: { ...(metadata || {}), lastUsedAddress: { ...(metadata?.lastUsedAddress || {}), [accountIndex]: addressIndex } }
    };
}

/**
 * Opens the next account of a wallet and hands out its first address, index 0. The account is the one after the
 * latest opened account; nobody names its number. It is refused (WalletRuleError, account-not-used) while the
 * latest account has no used address, so the accounts of a wallet are always found in their order by
 * discoverAddresses, whatever a restore from the recovery phrase knows.
 * @param seed The wallet's seed (seedFromMnemonic)
 * @param scheme The scheme of the wallet's keys, the scheme field of its wallet file
 * @param metadata The metadata of the wallet file; it is not changed
 * @returns The first address of the new account, and the metadata to store
 */
export async function addWalletAccount(seed: Uint8Array, scheme: SignatureScheme, metadata: WalletMetadata | undefined): Promise<NewWalletAddress> {
    const opened = trackedAccounts(metadata);
    const latest = opened[opened.length - 1];
    if (!await anyUsed(seed, scheme, latest, 0, lastHandedOut(metadata, latest))) {
        throw new WalletRuleError(`Account ${latest} has no used address yet: a new account can be added after it has received a payment`, 'account-not-used', latest);
    }
    return handOut(seed, scheme, metadata, latest + 1, 0);
}

/**
 * Hands out the next address of an opened account of a wallet. It is refused (WalletRuleError) for an account that
 * is not opened (account-not-opened: accounts are opened by addWalletAccount, account 0 is always opened), and
 * when ADDRESS_GAP_LIMIT unused addresses already lie after the last used address of the account (address-gap),
 * so every address handed out stays inside the range discoverAddresses reads.
 * @param seed The wallet's seed (seedFromMnemonic)
 * @param scheme The scheme of the wallet's keys, the scheme field of its wallet file
 * @param metadata The metadata of the wallet file; it is not changed
 * @param accountIndex An opened account of the wallet
 * @returns The new address, and the metadata to store
 */
export async function nextWalletAddress(seed: Uint8Array, scheme: SignatureScheme, metadata: WalletMetadata | undefined, accountIndex: number): Promise<NewWalletAddress> {
    if (!trackedAccounts(metadata).includes(accountIndex)) {
        throw new WalletRuleError(`Account ${accountIndex} is not an opened account of the wallet`, 'account-not-opened', accountIndex);
    }
    const last = lastHandedOut(metadata, accountIndex);
    // fewer than ADDRESS_GAP_LIMIT addresses handed out leave room without a read; otherwise one used address among the last ADDRESS_GAP_LIMIT does
    if (last >= ADDRESS_GAP_LIMIT - 1 && !await anyUsed(seed, scheme, accountIndex, last - ADDRESS_GAP_LIMIT + 1, last)) {
        throw new WalletRuleError(`Account ${accountIndex} has ${ADDRESS_GAP_LIMIT} unused addresses after its last used one: a new address can be made after one of them has received a payment`, 'address-gap', accountIndex);
    }
    return handOut(seed, scheme, metadata, accountIndex, last + 1);
}

/** Most recent transactions of an address, newest first, each with the fee it paid when it paid one. From the read address. */
export function fetchTransactions(address: string, limit = 20): Promise<TransactionRecord[]> {
    return request('read', ENDPOINTS.transactions(address, limit), { method: 'GET' }, body => {
        const list = isRecord(body) ? body.transactions : body;
        if (!Array.isArray(list)) throw new ApiError('The transactions response has no "transactions" list');
        return list.filter(isRecord).map(item => ({
            txid: typeof item.txid === 'string' ? item.txid : '',
            type: typeof item.type === 'string' ? item.type : '',
            from: typeof item.from === 'string' ? item.from : '',
            to: typeof item.to === 'string' ? item.to : '',
            amount: typeof item.amount === 'string' ? item.amount : String(item.amount ?? ''),
            timestamp: typeof item.timestamp === 'number' ? item.timestamp : 0,
            method: typeof item.method === 'string' ? item.method : undefined,
            status: typeof item.status === 'string' ? item.status : undefined,
            fee: feeOf(item, 'transactions')
        }));
    });
}

/**
 * The history of a whole wallet in one request: the transactions of the listed addresses merged, newest first,
 * each transaction once, a page at a time; before is the next of the previous page. From the read address.
 * @param addresses The addresses of the wallet, at least one
 * @param limit Number of transactions of the page, up to 100
 * @param before The next of the previous page, for the page of older transactions
 */
export async function fetchWalletTransactions(addresses: string[], limit = 20, before?: string): Promise<WalletTransactionsPage> {
    if (addresses.length === 0) {
        throw new ApiError('The wallet history needs at least one address');
    }
    return request('read', ENDPOINTS.transactionsQuery(), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ addresses, limit, before }) }, body => {
        if (!isRecord(body) || !Array.isArray(body.transactions)) throw new ApiError('The wallet transactions response has no "transactions" list');
        const transactions = body.transactions.map(item => {
            if (!isRecord(item)) throw new ApiError('The wallet transactions response holds a transaction that is not an object');
            return {
                txid: expectString(item, 'txid', 'wallet transactions'),
                type: expectString(item, 'type', 'wallet transactions'),
                from: expectString(item, 'from', 'wallet transactions'),
                to: expectString(item, 'to', 'wallet transactions'),
                amount: expectString(item, 'amount', 'wallet transactions'),
                asset: expectString(item, 'asset', 'wallet transactions'),
                timestamp: expectNumber(item, 'timestamp', 'wallet transactions'),
                blockCount: expectNumber(item, 'blockCount', 'wallet transactions'),
                position: expectNumber(item, 'position', 'wallet transactions'),
                method: typeof item.method === 'string' ? item.method : undefined,
                fee: feeOf(item, 'wallet transactions'),
                balanceChanges: balanceChangesOf(item)
            };
        });
        return { transactions, next: typeof body.next === 'string' ? body.next : null, height: expectNumber(body, 'height', 'wallet transactions') };
    });
}

/**
 * One transaction by its id, with the height of the block that holds it and the fee it paid, or null while the mirror does not have
 * it (the mirror's 404 with details.height: not in a block yet, or not mirrored yet). Any other failure throws,
 * a malformed id and a 404 of an unknown route included. From the read address.
 */
export async function fetchTransaction(txid: string): Promise<TransactionRecord | null> {
    try {
        return await request('read', ENDPOINTS.transaction(txid), { method: 'GET' }, body => {
            if (!isRecord(body)) throw new ApiError('The transaction response is not an object');
            return {
                txid: expectString(body, 'txid', 'transaction'),
                type: expectString(body, 'type', 'transaction'),
                from: expectString(body, 'from', 'transaction'),
                to: expectString(body, 'to', 'transaction'),
                amount: expectString(body, 'amount', 'transaction'),
                timestamp: expectNumber(body, 'timestamp', 'transaction'),
                method: typeof body.method === 'string' ? body.method : undefined,
                asset: expectString(body, 'asset', 'transaction'),
                blockCount: expectNumber(body, 'blockCount', 'transaction'),
                fee: feeOf(body, 'transaction')
            };
        });
    } catch (err) {
        if (err instanceof ApiError && err.status === 404 && isRecord(err.details) && typeof err.details.height === 'number') {
            return null;
        }
        throw err;
    }
}

/** The public key of an answer: the key itself, which gives the address. Refused for any other. */
function publicKeyOf(value: unknown, address: string, where: string): SignerPublicKey {
    if (!isRecord(value)) throw new ApiError(`The response for ${where} has no "publicKey" object`);
    const key = signerPublicKeyOf(value, `${where} publicKey`);
    let keyAddress: string;
    try {
        keyAddress = createUserAddress(key);
    } catch {
        throw new ApiError(`The response for ${where} holds a public key of ${address} that is not a well-formed key`);
    }
    if (keyAddress !== address) throw new ApiError(`The response for ${where} holds a public key that does not give the address ${address}`);
    return key;
}

/** The signature entries of an answer, which give the signature hash. Refused for any other. */
function signatureEntriesOf(item: Record<string, unknown>, hash: string, where: string): string[] {
    const entries = expectEntries(item, 'signature', where);
    if (signatureHash(entries) !== hash) throw new ApiError(`The response for ${where} holds signatures that do not give the signature hash ${hash}`);
    return entries;
}

/**
 * The public key of an address with the height of the block that carried it first, or null while the mirror does
 * not have it (the mirror's 404 with details.height). The key answered is checked: it gives the address asked, and
 * an answer with any other key is refused. Any other failure throws, an invalid address and a 404 of an unknown
 * route included. From the read address.
 */
export async function fetchPublicKey(address: string): Promise<AccountPublicKey | null> {
    try {
        return await request('read', ENDPOINTS.accountPublicKey(address), { method: 'GET' }, body => {
            if (!isRecord(body)) throw new ApiError('The public key response is not an object');
            if (body.address !== address) throw new ApiError(`The public key response holds the address "${String(body.address)}" where ${address} was asked`);
            return { address, publicKey: publicKeyOf(body.publicKey, address, 'public key'), blockCount: expectNumber(body, 'blockCount', 'public key') };
        });
    } catch (err) {
        if (err instanceof ApiError && err.status === 404 && isRecord(err.details) && typeof err.details.height === 'number') {
            return null;
        }
        throw err;
    }
}

/**
 * The signature entries of a signature hash with the height of the block that carried them first, or null while
 * the mirror does not have them (the mirror's 404 with details.height). The entries answered are checked: they give
 * the hash asked (signatureHash), and an answer with any other entries is refused. Any other failure throws, a
 * malformed hash and a 404 of an unknown route included. From the read address.
 * @param hash The signature hash, as an envelope of a transaction or a block header names it: 64 lower-case hex characters
 */
export async function fetchSignature(hash: string): Promise<SignatureRecord | null> {
    try {
        return await request('read', ENDPOINTS.signature(hash), { method: 'GET' }, body => {
            if (!isRecord(body)) throw new ApiError('The signature response is not an object');
            if (body.hash !== hash) throw new ApiError(`The signature response holds the signature hash "${String(body.hash)}" where ${hash} was asked`);
            return { hash, signature: signatureEntriesOf(body, hash, 'signature'), blockCount: expectNumber(body, 'blockCount', 'signature') };
        });
    } catch (err) {
        if (err instanceof ApiError && err.status === 404 && isRecord(err.details) && typeof err.details.height === 'number') {
            return null;
        }
        throw err;
    }
}

/**
 * One transaction as the chain holds it, with the public key and the signatures of each of its signers, its block
 * height and its position, or null while the mirror does not have it (the mirror's 404 with details.height). One
 * request. The answer is checked, so a client shows and uses it without a check of its own: the transaction gives
 * the transaction id asked (computeTxId); the signers are those of its signature list, one per envelope and in its
 * order, by address and signature hash; every key gives its address and every list its hash; the keys and lists are
 * exactly what the envelopes name (requireExactDetached); and every signature verifies over the transaction with
 * its key, by the rules of the protocol version the transaction carries (resolveTransaction,
 * validateTransactionSignatures). An answer that fails one of them is refused. Any other failure throws, a
 * malformed id and a 404 of an unknown route included. From the read address.
 * @param txid The transaction id: 64 lower-case hex characters
 */
export async function fetchTransactionSignatures(txid: string): Promise<TransactionSignatures | null> {
    const where = 'transaction signatures';
    try {
        return await request('read', ENDPOINTS.transactionSignatures(txid), { method: 'GET' }, body => {
            if (!isRecord(body)) throw new ApiError('The transaction signatures response is not an object');
            if (body.txid !== txid) throw new ApiError(`The transaction signatures response holds the transaction id "${String(body.txid)}" where ${txid} was asked`);
            if (!isRecord(body.transaction)) throw new ApiError(`The response for ${where} has no "transaction" object`);
            if (!Array.isArray(body.signers)) throw new ApiError(`The response for ${where} has no "signers" list`);
            const transaction = body.transaction as unknown as Transaction;
            let computed: string;
            try {
                computed = computeTxId(transaction);
            } catch {
                throw new ApiError(`The response for ${where} holds a transaction whose id cannot be computed`);
            }
            if (computed !== txid) throw new ApiError(`The response for ${where} holds a transaction whose id is ${computed}, not ${txid}`);
            const envelopes: unknown[] = Array.isArray(transaction.signature) ? transaction.signature : [];
            if (body.signers.length !== envelopes.length) throw new ApiError(`The response for ${where} holds ${body.signers.length} signers for the ${envelopes.length} signatures of the transaction`);
            const detached: DetachedSignatures = { publicKeys: {}, signatures: {} };
            const signers: TransactionSigner[] = body.signers.map((item, index) => {
                if (!isRecord(item)) throw new ApiError('The transaction signatures response holds a signer that is not an object');
                const address = expectString(item, 'address', `${where} signers`);
                const hash = expectString(item, 'signatureHash', `${where} signers`);
                const envelope = envelopes[index];
                if (!isRecord(envelope) || !Array.isArray(envelope.publickey) || envelope.publickey[0] !== address || !Array.isArray(envelope.signature) || envelope.signature[0] !== hash) {
                    throw new ApiError(`The response for ${where} holds a signer ${index} that is not the signer of signature ${index} of the transaction`);
                }
                const publicKey = publicKeyOf(item.publicKey, address, `${where} signers`);
                const signature = signatureEntriesOf(item, hash, `${where} signers`);
                detached.publicKeys[address] = publicKey;
                detached.signatures[hash] = signature;
                return { address, publicKey, signatureHash: hash, signature };
            });
            let failure: string | undefined;
            try {
                requireExactDetached(detached, transaction.signature);
                failure = validateTransactionSignatures(resolveTransaction(transaction, detached)).error;
            } catch (err) {
                failure = err instanceof Error ? err.message : String(err);
            }
            if (failure !== undefined) throw new ApiError(`The response for ${where} holds a transaction that does not verify: ${failure}`);
            return { txid, blockCount: expectNumber(body, 'blockCount', where), position: expectNumber(body, 'position', where), transaction, signers };
        });
    } catch (err) {
        if (err instanceof ApiError && err.status === 404 && isRecord(err.details) && typeof err.details.height === 'number') {
            return null;
        }
        throw err;
    }
}

/** The location of a contract as the chain names it. Throws when the answer carries a value that is not a ContractLocation. */
function expectContractLocation(location: string): ContractLocation {
    const known = Object.values(ContractLocation).find(value => value === location);
    if (!known) throw new ApiError(`The contract response has an unknown "location": ${location}`);
    return known;
}

/** The contract metadata a call transaction must carry: the chain's acct/<cid>/meta record of the active version. From the read address, as every read. */
export function fetchContract(cid: string): Promise<ContractMeta> {
    return request('read', ENDPOINTS.contract(cid), { method: 'GET' }, body => {
        if (!isRecord(body)) throw new ApiError('The contract response is not an object');
        return {
            cid: typeof body.cid === 'string' ? body.cid : cid,
            codeHash: expectString(body, 'codeHash', 'contract'),
            sandboxHash: expectString(body, 'sandboxHash', 'contract'),
            location: expectContractLocation(expectString(body, 'location', 'contract'))
        };
    });
}

/**
 * One cell of the chain state by its key (the keys are built with NSkey of streembit-bc-types), or null while
 * the mirror does not have it (the mirror's 404 with details.height). Any other failure throws, the mirror's
 * refusal of a prefix it does not serve and a 404 of an unknown route included. From the read address.
 */
export async function fetchCell(key: string): Promise<CellRecord | null> {
    try {
        return await request('read', ENDPOINTS.cell(key), { method: 'GET' }, body => {
            if (!isRecord(body)) throw new ApiError('The cell response is not an object');
            if (body.value === undefined || body.value === null) throw new ApiError('The response for cell has no "value" field');
            return { key: expectString(body, 'key', 'cell'), value: body.value, height: expectNumber(body, 'height', 'cell') };
        });
    } catch (err) {
        if (err instanceof ApiError && err.status === 404 && isRecord(err.details) && typeof err.details.height === 'number') {
            return null;
        }
        throw err;
    }
}

/**
 * The latest completed trade, or null while no trade exists (the mirror's 404 with details.height). Any other
 * failure throws, a 404 of an unknown route included. From the read address.
 */
export async function fetchPrice(): Promise<MarketPrice | null> {
    try {
        return await request('read', ENDPOINTS.price(), { method: 'GET' }, body => {
            if (!isRecord(body)) throw new ApiError('The price response is not an object');
            return {
                currency: expectString(body, 'currency', 'price'),
                price: expectString(body, 'price', 'price'),
                trades: expectNumber(body, 'trades', 'price'),
                updated: expectString(body, 'updated', 'price'),
                amount: expectString(body, 'amount', 'price'),
                expectedSats: expectNumber(body, 'expectedSats', 'price'),
                satsPerSbrit: expectString(body, 'satsPerSbrit', 'price'),
                saleId: expectString(body, 'saleId', 'price'),
                tradeHeight: expectNumber(body, 'tradeHeight', 'price'),
                height: expectNumber(body, 'height', 'price')
            };
        });
    } catch (err) {
        if (err instanceof ApiError && err.status === 404 && isRecord(err.details) && typeof err.details.height === 'number') {
            return null;
        }
        throw err;
    }
}

/** The SBRIT minted so far, the time of the latest mint and the scheduled time of the next one. From the read address. */
export async function fetchMintInfo(): Promise<MintInfo> {
    return request('read', ENDPOINTS.mint(), { method: 'GET' }, body => {
        if (!isRecord(body)) throw new ApiError('The mint response is not an object');
        const stringOrNull = (field: string): string | null => body[field] === null ? null : expectString(body, field, 'mint');
        return {
            totalMinted: expectString(body, 'totalMinted', 'mint'),
            maxSupply: expectString(body, 'maxSupply', 'mint'),
            lastMintTime: stringOrNull('lastMintTime'),
            nextMintTime: stringOrNull('nextMintTime'),
            intervalMilliSeconds: body.intervalMilliSeconds === null ? null : expectNumber(body, 'intervalMilliSeconds', 'mint'),
            height: expectNumber(body, 'height', 'mint')
        };
    });
}

/** The newest completed trades, a page at a time; before is the next of the previous page. From the read address. */
export async function fetchTrades(limit = 20, before?: string): Promise<TradesPage> {
    return request('read', ENDPOINTS.trades(limit, before), { method: 'GET' }, body => {
        if (!isRecord(body) || !Array.isArray(body.trades)) throw new ApiError('The trades response has no "trades" list');
        const trades = body.trades.map(item => {
            if (!isRecord(item)) throw new ApiError('The trades response holds a trade that is not an object');
            return {
                saleId: expectString(item, 'saleId', 'trades'),
                cid: expectString(item, 'cid', 'trades'),
                seller: expectString(item, 'seller', 'trades'),
                buyer: expectString(item, 'buyer', 'trades'),
                amount: expectString(item, 'amount', 'trades'),
                expectedSats: expectNumber(item, 'expectedSats', 'trades'),
                satsPerSbrit: expectString(item, 'satsPerSbrit', 'trades'),
                usdPriceOfSbrit: expectString(item, 'usdPriceOfSbrit', 'trades'),
                closedAt: expectNumber(item, 'closedAt', 'trades'),
                height: expectNumber(item, 'height', 'trades')
            };
        });
        return { trades, next: typeof body.next === 'string' ? body.next : null, height: expectNumber(body, 'height', 'trades') };
    });
}

/** Submit a signed transaction to the node address: the transaction with the public keys and signatures of its signers, as signTransaction gives it, sent as deterministic JSON. */
export function submitTransaction(submission: TransactionSubmission): Promise<SubmitResult> {
    return request('node', ENDPOINTS.submit(), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: encodeDeterministicJSON(submission, { asString: true }) }, body => {
        if (!isRecord(body)) throw new ApiError('The submission response is not an object');
        return { txid: expectString(body, 'txid', 'submission'), status: body.status === 'pending' ? 'pending' : 'included' };
    });
}

/**
 * Submit a transaction built on the sequence the read address reported, and follow the sequence rule when the
 * node refuses it: the read address can be a block or two behind the node, the node then answers
 * ERR_INVALID_SEQUENCE with the sequence it expects in details.expected, and the transaction is built and signed
 * again with that sequence and submitted once more. There is one such second submission, never a loop; any
 * other refusal, and a refusal of the second submission, is thrown as it came.
 * @param sequence The sequence of the first submission: the account's sequence from fetchAccount plus one
 * @param signedTransaction Builds and signs the transaction with the given sequence and returns the submission signTransaction gives; called once, or twice when the node names another sequence
 * @returns The node's answer, the sequence the accepted transaction carries and whether it took the second submission
 */
export async function submitWithSequenceRetry(sequence: number, signedTransaction: (sequence: number) => Promise<TransactionSubmission>): Promise<SequencedSubmitResult> {
    try {
        const result = await submitTransaction(await signedTransaction(sequence));
        return { ...result, sequence, resubmitted: false };
    } catch (err) {
        if (!(err instanceof ApiError) || err.code !== ErrorCode.ERR_INVALID_SEQUENCE || !isRecord(err.details)) {
            throw err;
        }
        const expected = err.details.expected;
        if (typeof expected !== 'number' || !Number.isInteger(expected) || expected < 1 || expected === sequence) {
            throw err;
        }
        const result = await submitTransaction(await signedTransaction(expected));
        return { ...result, sequence: expected, resubmitted: true };
    }
}

/**
 * Request a faucet grant for an address: the Accountable Node of a test network pays the amount from its own
 * address. The network is the one the program registered with configureNetwork: on any network outside
 * FAUCET_NETWORKS the request is refused here and nothing is sent to the node. The node checks the network again and decides the
 * rest: its refusals (403 on another network or on a validator, 400 for an invalid address, for one that holds
 * the amount already and while the node cannot pay) are thrown as ApiError with its code and status.
 * @param address The user address that receives the grant
 * @returns The node's answer: the transfer's txid, its status and the amount
 */
export async function requestFaucet(address: string): Promise<FaucetResult> {
    const network = requireStatedNetwork();
    if (!FAUCET_NETWORKS.includes(network)) {
        throw new ApiError(`The faucet is not available on ${network}: it is served on ${FAUCET_NETWORKS.join(' and ')} only. No request was sent to the Accountable Node.`);
    }
    return request('node', ENDPOINTS.faucet(), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: encodeDeterministicJSON({ address }, { asString: true }) }, body => {
        if (!isRecord(body)) throw new ApiError('The faucet response is not an object');
        return { txid: expectString(body, 'txid', 'faucet'), status: body.status === 'pending' ? 'pending' : 'included', amount: expectString(body, 'amount', 'faucet') };
    });
}

const MULTISIG_STATUSES: readonly string[] = ['pending', 'submitted', 'expired', 'stale'] satisfies PendingMultisigStatus[];
const MULTISIG_SUBMISSION_STATUSES: readonly string[] = ['submitted', 'stale', 'failed'] satisfies MultisigSubmission['status'][];

/** A list of one or more strings, the form of an envelope's publickey and signature, whatever the scheme */
function expectEntries(body: Record<string, unknown>, field: string, where: string): string[] {
    const value = body[field];
    if (!Array.isArray(value) || value.length === 0 || !value.every(entry => typeof entry === 'string')) {
        throw new ApiError(`The response for ${where} has no "${field}" list of strings`);
    }
    return value as string[];
}

/** One of the values a field may have */
function expectOneOf<T extends string>(body: Record<string, unknown>, field: string, values: readonly T[], where: string): T {
    const value = expectString(body, field, where);
    if (!(values as readonly string[]).includes(value)) {
        throw new ApiError(`The response for ${where} has the unknown "${field}" value "${value}"`);
    }
    return value as T;
}

const KEY_SOURCES = ['key', 'location'] as const satisfies readonly PublicKeySource[];
const SIGNATURE_SOURCES = ['signature', 'hash'] as const satisfies readonly SignatureSource[];

/** A public key as the node writes it: keysource, publickey, scheme */
function signerPublicKeyOf(item: Record<string, unknown>, where: string): SignerPublicKey {
    return {
        keysource: expectOneOf(item, 'keysource', KEY_SOURCES, where),
        publickey: expectEntries(item, 'publickey', where),
        scheme: expectString(item, 'scheme', where) as SignatureScheme
    };
}

/** One request waiting for signatures, as the node's multisig routes answer it; the unsigned transaction is kept as it came, its bytes are what the signers sign */
function multisigRecordOf(value: unknown): PendingMultisigTx {
    if (!isRecord(value)) throw new ApiError('The multisig response holds a record that is not an object');
    const unsignedTx = value.unsignedTx;
    if (!isRecord(unsignedTx)) throw new ApiError('The response for multisig record has no "unsignedTx" object');
    for (const field of ['type', 'from', 'to', 'method', 'data']) {
        expectString(unsignedTx, field, 'multisig record unsignedTx');
    }
    expectNumber(unsignedTx, 'sequence', 'multisig record unsignedTx');
    expectNumber(unsignedTx, 'timestamp', 'multisig record unsignedTx');
    const status = expectString(value, 'status', 'multisig record');
    if (!MULTISIG_STATUSES.includes(status)) throw new ApiError(`The multisig response holds a record with the unknown status "${status}"`);
    const signers = value.authorizedSigners;
    if (!Array.isArray(signers)) throw new ApiError('The response for multisig record has no "authorizedSigners" list');
    const authorizedSigners: SignerPublicKey[] = signers.map(item => {
        if (!isRecord(item)) throw new ApiError('The multisig response holds an authorised signer that is not an object');
        return signerPublicKeyOf(item, 'multisig record authorizedSigners');
    });
    if (!Array.isArray(value.signatures)) throw new ApiError('The response for multisig record has no "signatures" list');
    const signatures: PendingMultisigSignature[] = value.signatures.map(item => {
        if (!isRecord(item)) throw new ApiError('The multisig response holds a signature that is not an object');
        return {
            ...signerPublicKeyOf(item, 'multisig record signatures'),
            signature: expectEntries(item, 'signature', 'multisig record signatures'),
            signaturesource: expectOneOf(item, 'signaturesource', SIGNATURE_SOURCES, 'multisig record signatures'),
            receivedAt: expectNumber(item, 'receivedAt', 'multisig record signatures')
        };
    });
    return {
        id: expectString(value, 'id', 'multisig record'),
        unsignedTx: unsignedTx as unknown as PendingMultisigTx['unsignedTx'],
        contract: expectString(value, 'contract', 'multisig record'),
        method: expectString(value, 'method', 'multisig record'),
        thresholdM: expectNumber(value, 'thresholdM', 'multisig record'),
        authorizedSigners,
        signatures,
        status: status as PendingMultisigStatus,
        createdAt: expectNumber(value, 'createdAt', 'multisig record'),
        expiresAt: expectNumber(value, 'expiresAt', 'multisig record'),
        submittedTxId: typeof value.submittedTxId === 'string' ? value.submittedTxId : undefined
    };
}

/** The outcome of the node's submission attempt in a multisig answer, undefined when the answer has none: the threshold is not reached yet */
function multisigSubmissionOf(value: unknown): MultisigSubmission | undefined {
    if (value === undefined || value === null) return undefined;
    if (!isRecord(value)) throw new ApiError('The multisig response holds a submission that is not an object');
    const status = expectString(value, 'status', 'multisig submission');
    if (!MULTISIG_SUBMISSION_STATUSES.includes(status)) throw new ApiError(`The multisig response holds a submission with the unknown status "${status}"`);
    return {
        status: status as MultisigSubmission['status'],
        txId: typeof value.txId === 'string' ? value.txId : undefined,
        response: typeof value.response === 'string' ? value.response : undefined,
        reason: typeof value.reason === 'string' ? value.reason : undefined
    };
}

/** The answer of the create and the signature routes: the record, and the submission outcome when this signature reached the threshold */
function multisigSignatureResponseOf(body: unknown): MultisigSignatureResponse {
    if (!isRecord(body)) throw new ApiError('The multisig response is not an object');
    const submission = multisigSubmissionOf(body.submission);
    return submission ? { record: multisigRecordOf(body.record), submission } : { record: multisigRecordOf(body.record) };
}

/**
 * Park an unsigned contract call at the node for the collection of its signatures. To the node address.
 * @param unsignedTx The contract call, built for the registered chain, without signatures
 * @param signature The sender's own signature over it (getTxSignatures with the sender's signer); the node parks nothing without it
 * @returns The record, and the submission outcome when the sender's signature alone reached the threshold
 */
export function createMultisigRequest(unsignedTx: ContractCallTransaction, signature: TransactionSignature): Promise<MultisigSignatureResponse> {
    const message: MultisigCreateRequest = { unsignedTx, signature };
    return request('node', ENDPOINTS.multisig(), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: encodeDeterministicJSON(message, { asString: true }) }, multisigSignatureResponseOf);
}

/**
 * The requests in which the public key is an authorised signer, oldest first. From the node address: the requests exist there alone.
 * @param signer The public key, as the node records its signers; sent as its public key string (encodePublicKey), which carries its scheme. Throws when the key is not carried itself or not well formed
 * @param status Only the requests of this status; all when left out
 */
export function fetchMultisigRequests(signer: SignerPublicKey, status?: PendingMultisigStatus): Promise<PendingMultisigTx[]> {
    return request('node', ENDPOINTS.multisig(encodePublicKey(signer), status), { method: 'GET' }, body => {
        if (!isRecord(body) || !Array.isArray(body.records)) throw new ApiError('The multisig response has no "records" list');
        return body.records.map(multisigRecordOf);
    });
}

/** One request by its id. From the node address. An unknown id is the node's 404, thrown as an ApiError with the code ERR_KEY_NOT_FOUND. */
export function fetchMultisigRequest(id: string): Promise<PendingMultisigTx> {
    return request('node', ENDPOINTS.multisigRequest(id), { method: 'GET' }, body => {
        if (!isRecord(body)) throw new ApiError('The multisig response is not an object');
        return multisigRecordOf(body.record);
    });
}

/**
 * Upload a signer's signature over the request's unsigned transaction (getTxSignatures over record.unsignedTx). To the node address.
 * @returns The record with the signature, and the submission outcome when this signature reached the threshold
 */
export function sendMultisigSignature(id: string, signature: TransactionSignature): Promise<MultisigSignatureResponse> {
    const message: MultisigSignatureUpload = { signature };
    return request('node', ENDPOINTS.multisigSignatures(id), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: encodeDeterministicJSON(message, { asString: true }) }, multisigSignatureResponseOf);
}

/** Retry the submission of a request that holds its signatures and whose automatic submission failed. To the node address. */
export function submitMultisigRequest(id: string): Promise<MultisigSubmitResponse> {
    return request('node', ENDPOINTS.multisigSubmit(id), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: encodeDeterministicJSON({}, { asString: true }) }, body => {
        if (!isRecord(body)) throw new ApiError('The multisig response is not an object');
        const submission = multisigSubmissionOf(body.submission);
        if (!submission) throw new ApiError('The response for multisig submit has no "submission" object');
        return { record: multisigRecordOf(body.record), submission };
    });
}

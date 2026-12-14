/**
 * Transaction building, signing, signing preimage, txid and attestation preimage.
 *
 * Account state is passed in: the caller supplies the sender's next sequence, which a wallet obtains from the API
 * (./api). Contract calls also need the contract's codeHash, sandboxHash and location from the API (the node
 * reads them from acct/<cid>/meta). The chain id and the protocol version are not passed in: a transaction is
 * built with the chain id and the version of the network the program registered once with configureNetwork, and
 * is not built while none is registered.
 *
 * Signing preimage (serializeForSigning): the deterministic JSON of the transaction without signature and
 * fee, as hex. The fee amount and asset stay on the transaction; the fee recipient is the attester the block
 * header names, so no transaction carries one.
 * txid: Blake2b-256 over chainId || timestamp || payload || JSON(signature) || salt || sequence.
 *
 * A signature is the envelope { keysource, publickey, scheme, signature, signaturesource } of a signature scheme,
 * built with its fields in that order: the txid hashes the signature list as written, and a received transaction
 * has its fields in that alphabetical order, so the builder and the receiver compute the same txid.
 * A signed transaction has one form and so one txid: an envelope has exactly these five fields, and several
 * envelopes are in ascending order of their scheme name, then of their publickey entries one by one, compared as
 * the written text. The functions here write that order, whatever the order of the signers or of the collected
 * signatures, and validateTransactionSignatures rejects an envelope with another field and envelopes in another
 * order.
 * Which schemes sign and verify a transaction is the rule of the protocol version it carries: tx.version, which
 * the builder wrote, and the schemes CHAIN_SCHEMES of streembit-bc-types lists for that version. getTxSignatures and signTransaction refuse to sign
 * with any other scheme, and validateTransactionSignatures rejects an envelope of any other scheme.
 * A signer is a key pair (TxSignParam): the public key with its keysecret.
 *
 * Multisig: getTxSignatures produces the detached signatures of several signers over the same preimage,
 * combineTxWithSigs puts collected signatures into the unsigned transaction, validateTransactionSignatures
 * applies the node's signature rules, pendingTxId is the identity of a transaction waiting for signatures.
 * The signature threshold and the policy of who may co-sign belong to the target contract and the node.
 *
 * The transaction types and the protocol constants come from streembit-bc-types; nothing is redeclared here.
 */

import type { Decimal } from 'decimal.js';
import { Dec } from './decimal';
import { TxType, AssetId, SBRIT_FEE_AMOUNT, ContractLocation, MAX_ALLOWED_SIGNATURES } from 'streembit-bc-types';
import type { Transaction, TransferTransaction, ContractCallTransaction, BootstrapCallTx, TransactionSignature, TxSignParam } from 'streembit-bc-types';
import { encodeDeterministicJSON, bytesToHex, concat, utf8ToBytes, hexToBytes, randomBytes } from './encoding';
import { blake2b256, createSalt } from './hashing';
import { publicKeyOwnsAddress } from './address';
import { isSchemeImplemented } from './signing';
import { signForVersion, verifyForVersion, isSchemeAccepted, notAcceptedText, statedVersion, statedChainId } from './versioned';


export interface TransferParams {
    /** 'S' address */
    from: string;
    /** 'S' or 'C' address */
    to: string;
    /** decimal string */
    amount: string;
    /** SBRIT; the fee is charged in the same asset */
    asset: AssetId;
    /** the sender's next sequence (current + 1) */
    sequence: number;
    /** defaults to Date.now() */
    timestamp?: number;
    /** defaults to generateSalt(from) */
    salt?: string;
}

export interface ContractCallParams {
    /** 'S' address */
    from: string;
    /** contract 'C' address (also the cid) */
    to: string;
    method: string;
    /** method parameters, encoded as deterministic JSON hex; omit for a method without parameters (data is then ''); null encodes as JSON null */
    data?: Record<string, unknown> | null;
    /** from the contract metadata */
    codeHash: string;
    /** from the contract metadata */
    sandboxHash: string;
    /** from the contract metadata; defaults to ContractLocation.FS */
    location?: ContractLocation;
    /** defaults to '0' */
    amount?: string;
    sequence: number;
    timestamp?: number;
    salt?: string;
}

export interface SignatureValidationResult {
    valid: boolean;
    error?: string;
}

/** Positive decimal amount, optionally within [minAmount, maxAmount]. */
export function validateAmount(amount: string, options?: { minAmount?: string; maxAmount?: string }): boolean {
    try {
        const amt = new Dec(amount);
        if (amt.isNegative() || amt.isZero()) {
            return false;
        }
        if (options?.minAmount) {
            if (amt.lessThan(new Dec(options.minAmount))) {
                return false;
            }
        }
        if (options?.maxAmount) {
            if (amt.greaterThan(new Dec(options.maxAmount))) {
                return false;
            }
        }
        return true;
    } catch {
        return false;
    }
}

/** Fresh salt for a transaction: createSalt over the time, random bytes and the sender (32 hex chars). */
export function generateSalt(from: string): string {
    return createSalt(JSON.stringify({ t: Date.now(), r: bytesToHex(randomBytes(16)), from }));
}

/** Hex of the deterministic JSON of the transaction without signature and fee. */
export function serializeForSigning(tx: Transaction): string {
    const txCopy: Record<string, unknown> = { ...tx };
    delete txCopy.signature;
    delete txCopy.fee;
    return encodeDeterministicJSON(txCopy, { asHex: true });
}

function txIdPayload(tx: Transaction): string {
    const payload: Record<string, unknown> = {
        version: tx.version,
        chainid: tx.chainId,
        type: tx.type,
        from: tx.from,
        to: tx.to,
        amount: tx.amount,
        asset: tx.asset
    };
    if (tx.type === TxType.CONTRACT_CALL || tx.type === TxType.BOOTSTRAP_CALL) {
        const callTx = tx as ContractCallTransaction | BootstrapCallTx;
        payload.method = callTx.method;
        payload.data = callTx.data;
    }
    return JSON.stringify(payload, Object.keys(payload).sort());
}

/** txid of a signed transaction. 64 hex chars. */
export function computeTxId(tx: Transaction): string {
    const image = concat(
        utf8ToBytes(String(tx.chainId)),
        utf8ToBytes(String(tx.timestamp)),
        utf8ToBytes(txIdPayload(tx)),
        utf8ToBytes(JSON.stringify(tx.signature)),
        utf8ToBytes(tx.salt),
        utf8ToBytes(String(tx.sequence))
    );
    return bytesToHex(blake2b256(image));
}

/** Id of a transaction waiting for signatures: Blake2b-256 of the exact bytes the signers sign. */
export function pendingTxId(unsignedTx: ContractCallTransaction | BootstrapCallTx): string {
    return bytesToHex(blake2b256(hexToBytes(serializeForSigning(unsignedTx))));
}

/** Unsigned transfer with the fixed fee amount in the transfer's asset; the fee goes to the attester named in the block. */
export function buildTransferTx(p: TransferParams): TransferTransaction {
    if (p.asset !== AssetId.SBRIT) {
        throw new Error('Invalid or missing asset');
    }
    if (!p.from || p.from.length === 0) {
        throw new Error('Invalid or missing from field');
    }
    if (!p.to || p.to.length === 0) {
        throw new Error('Invalid or missing to field');
    }
    if (!p.amount || p.amount.length === 0) {
        throw new Error('Invalid or missing amount field');
    }
    if (!validateAmount(p.amount)) {
        throw new Error('Amount must be a positive number in string format');
    }
    return {
        version: statedVersion(),
        chainId: statedChainId(),
        type: TxType.TRANSFER,
        from: p.from,
        to: p.to,
        amount: p.amount,
        asset: p.asset,
        sequence: p.sequence,
        timestamp: p.timestamp ?? Date.now(),
        salt: p.salt ?? generateSalt(p.from),
        fee: { amount: SBRIT_FEE_AMOUNT, asset: p.asset },
        signature: []
    };
}

/** Unsigned contract call, as the node's ContractCallTxCreator assembles it. */
export function buildContractCallTx(p: ContractCallParams): ContractCallTransaction {
    if (!p.from || p.from.length === 0) {
        throw new Error('Invalid or missing from field');
    }
    if (!p.to || p.to.length === 0) {
        throw new Error('Invalid or missing to field');
    }
    if (!p.method || p.method.trim().length === 0) {
        throw new Error('Contract method name is required');
    }
    if (p.data !== undefined && p.data !== null && typeof p.data === 'string') {
        throw new Error('Contract call data must be a plain object with field names');
    }
    if (p.amount !== undefined && p.amount !== null && p.amount !== '') {
        let callAmount: Decimal;
        try {
            callAmount = new Dec(p.amount);
        } catch {
            throw new Error('Invalid amount format');
        }
        if (callAmount.lt('0')) {
            throw new Error('Amount cannot be negative');
        }
    }
    if (!p.codeHash || p.codeHash.trim().length === 0) {
        throw new Error(`Invalid or missing codeHash for contract at address: ${p.to}`);
    }
    if (!p.sandboxHash || p.sandboxHash.trim().length === 0) {
        throw new Error(`Invalid or missing sandboxHash for contract at address: ${p.to}`);
    }
    return {
        version: statedVersion(),
        chainId: statedChainId(),
        type: TxType.CONTRACT_CALL,
        from: p.from,
        to: p.to,
        amount: p.amount || '0',
        asset: AssetId.SBRIT,
        sequence: p.sequence,
        timestamp: p.timestamp ?? Date.now(),
        salt: p.salt ?? generateSalt(p.from),
        fee: { amount: SBRIT_FEE_AMOUNT, asset: AssetId.SBRIT },
        signature: [],
        data: p.data === undefined ? '' : encodeDeterministicJSON(p.data, { asHex: true }),
        method: p.method,
        codeHash: p.codeHash,
        sandboxHash: p.sandboxHash,
        cid: p.to,
        location: p.location ?? ContractLocation.FS
    };
}

/** Unsigned bootstrap method call: the contract call's fields, fee-free by type (genesis creates no SBRIT). */
export function buildBootstrapCallTx(p: ContractCallParams): BootstrapCallTx {
    const { fee: _fee, type: _type, ...call } = buildContractCallTx(p);
    return { ...call, type: TxType.BOOTSTRAP_CALL, fee: null };
}

/** The fields of a signature envelope; an envelope with any other field is rejected */
const ENVELOPE_FIELDS: readonly string[] = ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource'];

/**
 * The order of the envelopes of a transaction: by scheme name, then by the publickey entries one by one, as plain
 * comparison of the written text; of two lists that are equal as far as the shorter goes, the shorter is first.
 */
function compareEnvelopes(a: TransactionSignature, b: TransactionSignature): number {
    if (a.scheme < b.scheme) return -1;
    if (a.scheme > b.scheme) return 1;
    const shared = Math.min(a.publickey.length, b.publickey.length);
    for (let i = 0; i < shared; i++) {
        if (a.publickey[i] < b.publickey[i]) return -1;
        if (a.publickey[i] > b.publickey[i]) return 1;
    }
    return a.publickey.length - b.publickey.length;
}

/** Detached signatures of the signers over the transaction's signing preimage, in the order of the envelopes of a transaction, not of the signers given. Throws for a signer whose scheme the protocol version of the transaction does not accept. */
export async function getTxSignatures(tx: Transaction, signers: TxSignParam[]): Promise<TransactionSignature[]> {
    const dataHex = serializeForSigning(tx);
    const signatures: TransactionSignature[] = [];
    for (const signer of signers) {
        signatures.push(await signForVersion(dataHex, signer, tx.version));
    }
    return signatures.sort(compareEnvelopes);
}

/** Sign the transaction with the signers and set tx.signature. As the node's creators, refuses when no signer controls tx.from. */
export async function signTransaction<T extends Transaction>(tx: T, signers: TxSignParam[]): Promise<T> {
    if (signers.length === 0) {
        throw new Error('At least one signer is required');
    }
    if (!signers.some(signer => publicKeyOwnsAddress(tx.from, signer))) {
        throw new Error(signers.length === 1 ? 'Signer does not control the from address' : `None of the ${signers.length} signers control the from address: ${tx.from}`);
    }
    tx.signature = await getTxSignatures(tx, signers);
    return tx;
}

/** The node's ownership rule: at least one envelope controls tx.from, the address computed from its scheme and public key. False when there are no signatures; an envelope whose key is a location controls nothing here. */
export function validateTransactionAddressOwnership(tx: Transaction): boolean {
    if (!tx.signature || !Array.isArray(tx.signature) || tx.signature.length === 0) {
        return false;
    }
    return tx.signature.some(sig => sig && publicKeyOwnsAddress(tx.from, sig));
}

/** True when the value is a list of one or more non-empty strings, the form of an envelope's publickey and signature. */
function isEntries(value: unknown): value is string[] {
    return Array.isArray(value) && value.length > 0 && value.every(entry => typeof entry === 'string' && entry.length > 0);
}

/** Put collected signatures into an unsigned contract call or bootstrap call. */
export function combineTxWithSigs<T extends ContractCallTransaction | BootstrapCallTx>(tx: T, signatures: TransactionSignature[]): T {
    if (signatures.length === 0) {
        throw new Error('At least one signature is required');
    }
    if (tx.type !== TxType.CONTRACT_CALL && tx.type !== TxType.BOOTSTRAP_CALL) {
        throw new Error('Transaction is not a contract call transaction');
    }
    if (!tx.from || typeof tx.from !== 'string') {
        throw new Error('Invalid or missing from address');
    }
    if (!tx.to || typeof tx.to !== 'string') {
        throw new Error('Invalid or missing to address');
    }
    if (!tx.method || typeof tx.method !== 'string') {
        throw new Error('Invalid or missing method');
    }
    if (!tx.data || typeof tx.data !== 'string') {
        throw new Error('Invalid or missing data');
    }
    if (tx.sequence === undefined || typeof tx.sequence !== 'number') {
        throw new Error('Invalid or missing sequence');
    }
    if (!tx.timestamp || typeof tx.timestamp !== 'number') {
        throw new Error('Invalid or missing timestamp');
    }
    if (!tx.salt || typeof tx.salt !== 'string') {
        throw new Error('Invalid or missing salt');
    }
    if (!tx.cid || typeof tx.cid !== 'string') {
        throw new Error('Invalid or missing contract ID');
    }
    if (!tx.location) {
        throw new Error('Invalid or missing location');
    }
    for (const parsedSig of signatures) {
        if (!parsedSig || !isEntries(parsedSig.publickey)) {
            throw new Error('Invalid signature: missing or invalid publickey');
        }
        if (!parsedSig.scheme || typeof parsedSig.scheme !== 'string') {
            throw new Error('Invalid signature: missing or invalid scheme');
        }
        if (!isEntries(parsedSig.signature)) {
            throw new Error('Invalid signature: missing or invalid signature');
        }
        if (!parsedSig.keysource || typeof parsedSig.keysource !== 'string') {
            throw new Error('Invalid signature: missing or invalid keysource');
        }
        if (!parsedSig.signaturesource || typeof parsedSig.signaturesource !== 'string') {
            throw new Error('Invalid signature: missing or invalid signaturesource');
        }
    }
    // Each envelope is written with exactly its five fields in their order, and the envelopes in their one order, as the txid needs it
    return {
        ...tx,
        signature: signatures
            .map(sig => ({ keysource: sig.keysource, publickey: sig.publickey, scheme: sig.scheme, signature: sig.signature, signaturesource: sig.signaturesource }))
            .sort(compareEnvelopes)
    };
}

/**
 * The node's signature rules: non-empty, at most MAX_ALLOWED_SIGNATURES, every envelope has exactly the fields keysource,
 * publickey, scheme, signature and signaturesource, unique signers, the envelopes in ascending order of scheme and public
 * key, and every envelope verifies over the preimage with its scheme. An envelope that is not resolved, its key a
 * location or its signature a hash, is not valid here: the caller resolves it first. An envelope of a scheme that
 * is not implemented is not valid, with a text that says so, and so is an envelope of a scheme that the protocol
 * version of the transaction (tx.version) does not accept, CHAIN_SCHEMES of streembit-bc-types.
 */
export function validateTransactionSignatures(tx: Transaction): SignatureValidationResult {
    if (!tx.signature || !Array.isArray(tx.signature)) {
        return { valid: false, error: 'Missing or invalid signature array' };
    }
    if (tx.signature.length === 0) {
        return { valid: false, error: 'Signature array cannot be empty' };
    }
    if (tx.signature.length > MAX_ALLOWED_SIGNATURES) {
        return { valid: false, error: `Signature array cannot have more than ${MAX_ALLOWED_SIGNATURES} signatures` };
    }
    const seenPublicKeys = new Set<string>();
    for (let i = 0; i < tx.signature.length; i++) {
        const sig = tx.signature[i];
        if (!sig || !isEntries(sig.publickey) || !isEntries(sig.signature)) {
            return { valid: false, error: `Signature ${i}: Missing publickey or signature` };
        }
        if (typeof sig.scheme !== 'string' || sig.scheme.length === 0) {
            return { valid: false, error: `Signature ${i}: Missing scheme` };
        }
        const unexpected = Object.keys(sig).find(field => !ENVELOPE_FIELDS.includes(field));
        if (unexpected !== undefined) {
            return { valid: false, error: `Signature ${i}: Unexpected field ${unexpected}; a signature has the fields ${ENVELOPE_FIELDS.join(', ')} only` };
        }
        if (sig.keysource === 'location' || sig.signaturesource === 'hash') {
            return { valid: false, error: `Signature ${i}: Not resolved; its ${sig.keysource === 'location' ? 'public key is a location' : 'signature is a hash'}` };
        }
        if (sig.keysource !== 'key' || sig.signaturesource !== 'signature') {
            return { valid: false, error: `Signature ${i}: Invalid keysource or signaturesource` };
        }
        if (!isSchemeImplemented(sig.scheme)) {
            return { valid: false, error: `Signature ${i}: The signature scheme "${sig.scheme}" is not implemented` };
        }
        if (!isSchemeAccepted(sig.scheme, tx.version)) {
            return { valid: false, error: `Signature ${i}: ${notAcceptedText(sig.scheme, tx.version)}` };
        }
        // Two envelopes are from the same signer when their scheme and their publickey lists are equal
        const signerKey = JSON.stringify([sig.scheme, sig.publickey]);
        if (seenPublicKeys.has(signerKey)) {
            return { valid: false, error: `Duplicate signature: publickey ${sig.publickey[0]} appears multiple times` };
        }
        seenPublicKeys.add(signerKey);
    }
    for (let i = 1; i < tx.signature.length; i++) {
        if (compareEnvelopes(tx.signature[i - 1], tx.signature[i]) > 0) {
            return { valid: false, error: `Signature ${i}: Signatures must be in ascending order of their scheme and public keys` };
        }
    }
    const dataHex = serializeForSigning(tx);
    for (let i = 0; i < tx.signature.length; i++) {
        const sig = tx.signature[i];
        if (!verifyForVersion(dataHex, sig, tx.version)) {
            return { valid: false, error: `Signature ${i}: Invalid signature for publickey ${sig.publickey[0]}` };
        }
    }
    return { valid: true };
}

/** Deterministic JSON the node accepts for submission */
export function txToString(tx: Transaction): string {
    return encodeDeterministicJSON(tx, { asString: true });
}

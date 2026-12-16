/**
 * Block hash and the creator's block signature, as the node's core/block/Block.ts defines them.
 *
 * Block hash: Blake2b-256 of the deterministic JSON of chainId, version, txRoot, timestamp, parentHash and the
 * set attestation. The creator approval is excluded, so the hash is fixed before the block is signed.
 * Creator signature preimage: chainId (u32 LE) || timestamp (u64 LE) || concatenated txids || total value
 * || creatorId || parentHash (32 bytes) || attestation hash (32 bytes); the creator signs Blake2b-256 of it
 * with the scheme of the creator's key. The creator approval is the signature envelope with the creator's id, in
 * the compact form (./detached): the header carries the creator's address and the signature hash, and the key and
 * the signatures themselves are in the detached part that travels with the block. The preimage is that of the
 * block as it is carried: the txids and the attestation hash of the compact form.
 * The scheme has to be one the protocol version of the block header accepts (header.version, CHAIN_SCHEMES of
 * streembit-bc-types): signBlockAsCreator refuses any other and verifyCreatorSignature is false for it.
 * Attestation hash: Blake2b-256 of the deterministic JSON of the header's set attestation, signature included,
 * so the creator's signature covers the validator's verdicts and signature.
 * Total value: the sum of the non-zero transaction amounts as a decimal string, "0" when there is none.
 *
 * The Merkle transaction root is not here; the node computes and verifies it. The set attestation preimage
 * the validator signs is the node's, built from the SDK primitives.
 */

import type { Block, BlockHeader, CreatorApproval, DetachedSignatures, SetAttestation, Transaction, TxSignParam } from 'streembit-bc-types';
import { Dec } from './decimal';
import { encodeDeterministicJSON, bytesToHex, hexToBytes, concat, utf8ToBytes, encodeU32LE, encodeU64LE } from './encoding';
import { blake2b256 } from './hashing';
import { signForVersion, verifyForVersion } from './versioned';
import { computeTxId } from './transaction';
import { detachEnvelope, resolveEnvelope } from './detached';

function getTotalValueFromTransactions(transactions: Transaction[]): string {
    let total = new Dec(0);
    let any = false;
    for (const tx of transactions) {
        if (tx.amount && tx.amount !== '0') {
            total = total.plus(tx.amount);
            any = true;
        }
    }
    return any ? total.toString() : '0';
}

/** Sum of the block's non-zero transaction amounts as a decimal string; "0" when every amount is zero. */
export function getTotalValue(block: Block): string {
    return getTotalValueFromTransactions(block.transactions);
}

/** Blake2b-256 of the deterministic JSON of the set attestation, signature included. 64 hex chars. */
export function computeAttestationHash(attestation: SetAttestation): string {
    return bytesToHex(blake2b256(encodeDeterministicJSON(attestation)));
}

/** The bytes the creator signs the hash of: chainId || timestamp || txids || total value || creatorId || parentHash || attestation hash. */
export function createCreatorSignaturePreimage(chainId: number, timestamp: number, transactions: Transaction[], creatorId: string, parentHash: string, attestation: SetAttestation): Uint8Array {
    const txsConcatId = transactions.map(tx => computeTxId(tx)).join('');
    const totalValue = getTotalValueFromTransactions(transactions);
    return concat(
        encodeU32LE(chainId),
        encodeU64LE(BigInt(timestamp)),
        utf8ToBytes(txsConcatId),
        utf8ToBytes(totalValue),
        utf8ToBytes(creatorId),
        hexToBytes(parentHash),
        hexToBytes(computeAttestationHash(attestation))
    );
}

/** Block hash: Blake2b-256 over the deterministic JSON of chainId, version, txRoot, timestamp, parentHash and attestation. 64 hex chars. */
export function computeBlockHash(block: Block): string {
    const obj = {
        chainId: block.header.chainId,
        version: block.header.version,
        txRoot: block.header.txRoot,
        timestamp: block.header.timestamp,
        parentHash: block.header.parentHash,
        attestation: block.header.attestation
    };
    return bytesToHex(blake2b256(encodeDeterministicJSON(obj)));
}

function creatorSignatureHashHex(block: Block, creatorId: string): string {
    const h = block.header;
    return bytesToHex(blake2b256(createCreatorSignaturePreimage(h.chainId, h.timestamp, block.transactions, creatorId, h.parentHash, h.attestation)));
}

/** A copy of the block with the creator approval set, creatorId and the compact signature envelope of the creator's key pair, and the detached part that holds the creator's public key and signatures. */
export async function signBlockAsCreator(block: Block, creatorId: string, key: TxSignParam): Promise<{ block: Block; detached: DetachedSignatures }> {
    const { envelope, detached } = detachEnvelope(await signForVersion(creatorSignatureHashHex(block, creatorId), key, block.header.version));
    const creatorApproval: CreatorApproval = { creatorId, keysource: envelope.keysource, publickey: envelope.publickey, scheme: envelope.scheme, signature: envelope.signature, signaturesource: envelope.signaturesource };
    const header: BlockHeader = { ...block.header, creatorApproval };
    return { block: { header, transactions: block.transactions }, detached };
}

/**
 * True when the creator approval of the block, as it is carried, resolves from the detached part and its signature
 * verifies with the supplied public key over the block's preimage. False for an approval that is missing, is not
 * compact or does not resolve: its key or signatures are not supplied or do not give its address or its hash.
 */
export function verifyCreatorSignature(block: Block, detached: DetachedSignatures): boolean {
    const approval = block.header.creatorApproval;
    if (!approval || !approval.signature || !approval.publickey) {
        return false;
    }
    let envelope;
    try {
        envelope = resolveEnvelope({ keysource: approval.keysource, publickey: approval.publickey, scheme: approval.scheme, signature: approval.signature, signaturesource: approval.signaturesource }, detached);
    } catch {
        return false;
    }
    return verifyForVersion(creatorSignatureHashHex(block, approval.creatorId), envelope, block.header.version);
}

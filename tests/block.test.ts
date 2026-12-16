// Block hash and creator signature against the vectors of tests/block-vectors.json. The creator approval is a
// signature envelope of the scheme ed25519+ml-dsa-65, the one the protocol version of the block header accepts; it
// is written by scripts/vectors.ts with @noble/curves and @noble/post-quantum, with its key and signatures
// themselves: a block carries the compact form of it, which the tests make with detachEnvelope. The transaction
// signatures and the attestation carry placeholders. A block is signed and verified by the version in its header: no network is stated.
// The tiny and huge cases carry amounts that decimal.js would print in exponent form under its default
// toExpNeg/toExpPos, so they fail if the decimal configuration regresses.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { CHAIN_ID, SCHEME_ED25519, SCHEME_ED25519_MLDSA65, SCHEME_SECP256K1, SCHEME_SECP256K1_MLDSA65 } from 'streembit-bc-types';
import type { Block, TxSignParam } from 'streembit-bc-types';
import { computeBlockHash, createCreatorSignaturePreimage, getTotalValue, signBlockAsCreator, verifyCreatorSignature } from '../src/block';
import { bytesToHex, blake2b256, encodeU32LE, encodeU64LE, createKeyPair, isKeyPair, createUserAddress, signatureHash, detachEnvelope, resolveEnvelope, mergeDetached } from '../src/index';
import vectors from './block-vectors.json';

interface Vector {
    amounts: string[];
    totalValue: string;
    preimageHex: string;
    preimageHashHex: string;
    blockHash: string;
    signature: string[];
    block: Block;
}

const cases = vectors.cases as unknown as Record<string, Vector>;
const KEY = vectors.key as TxSignParam;

describe('block hash and creator signature', () => {
    for (const [name, v] of Object.entries(cases)) {
        it(`${name}: total value, preimage, hash and the vector's creator signature match`, () => {
            assert.equal(getTotalValue(v.block), v.totalValue);
            const h = v.block.header;
            const preimage = createCreatorSignaturePreimage(h.chainId, h.timestamp, v.block.transactions, vectors.creatorId, h.parentHash, h.attestation);
            assert.equal(bytesToHex(preimage), v.preimageHex);
            assert.equal(bytesToHex(blake2b256(preimage)), v.preimageHashHex);
            assert.equal(computeBlockHash(v.block), v.blockHash);
            assert.equal(h.chainId, CHAIN_ID.DEVNET_1);
            assert.ok(v.block.transactions.every(tx => tx.chainId === CHAIN_ID.DEVNET_1));
            assert.deepEqual(v.block.header.creatorApproval.signature, v.signature);
            assert.deepEqual(v.block.header.creatorApproval.publickey, KEY.publickey);
            assert.equal(v.block.header.creatorApproval.scheme, SCHEME_ED25519_MLDSA65);
            // the block carries the compact form of the vector's approval; the preimage does not hold the approval
            const approval = detachEnvelope(v.block.header.creatorApproval);
            const carried: Block = { ...v.block, header: { ...v.block.header, creatorApproval: approval.envelope } };
            assert.equal(computeBlockHash(carried), v.blockHash);
            assert.equal(verifyCreatorSignature(carried, approval.detached), true);
            assert.equal(verifyCreatorSignature(v.block, approval.detached), false, 'an approval that carries its key itself is not the form a block carries');
        });
    }

    it('signs a block so that verifyCreatorSignature accepts it, and rejects tampering', async () => {
        assert.ok(isKeyPair(KEY));
        const creatorAddress = createUserAddress(KEY);
        const unsigned: Block = { ...cases.plain.block, header: { ...cases.plain.block.header, creatorApproval: { creatorId: '', keysource: 'key', publickey: [], scheme: SCHEME_ED25519_MLDSA65, signature: [], signaturesource: 'signature' } } };
        const { block: signed, detached } = await signBlockAsCreator(unsigned, vectors.creatorId, KEY);
        const approval = signed.header.creatorApproval;
        assert.deepEqual(Object.keys(approval), ['creatorId', 'keysource', 'publickey', 'scheme', 'signature', 'signaturesource']);
        assert.equal(approval.creatorId, vectors.creatorId);
        // the header carries the compact approval: the creator's address and the signature hash
        assert.equal(approval.keysource, 'location');
        assert.deepEqual(approval.publickey, [creatorAddress]);
        assert.equal(approval.scheme, SCHEME_ED25519_MLDSA65);
        assert.equal(approval.signaturesource, 'hash');
        assert.equal(approval.signature.length, 1);
        // the key and the signatures themselves are in the detached part
        assert.deepEqual(detached.publicKeys, { [creatorAddress]: { keysource: 'key', publickey: KEY.publickey, scheme: SCHEME_ED25519_MLDSA65 } });
        const entries = detached.signatures[approval.signature[0]];
        assert.equal(entries.length, 2);
        assert.equal(signatureHash(entries), approval.signature[0]);
        assert.notDeepEqual(entries, cases.plain.signature, 'a new signature of the same block differs');
        assert.deepEqual(resolveEnvelope(approval, detached), { creatorId: vectors.creatorId, keysource: 'key', publickey: KEY.publickey, scheme: SCHEME_ED25519_MLDSA65, signature: entries, signaturesource: 'signature' });
        assert.equal(verifyCreatorSignature(signed, detached), true);
        assert.equal(computeBlockHash(signed), computeBlockHash(unsigned), 'the creator approval is not part of the hash');

        const otherAmount = { ...signed, transactions: [{ ...signed.transactions[0], amount: '6' }, ...signed.transactions.slice(1)] } as Block;
        assert.equal(verifyCreatorSignature(otherAmount, detached), false);
        const otherCreator = { ...signed, header: { ...signed.header, creatorApproval: { ...approval, creatorId: 'someone' } } };
        assert.equal(verifyCreatorSignature(otherCreator, detached), false);
        assert.equal(verifyCreatorSignature(unsigned, detached), false);

        // an approval that does not resolve from the detached part approves nothing
        const otherPair = createKeyPair(SCHEME_ED25519_MLDSA65);
        const otherAddress = createUserAddress(otherPair);
        const otherSigner = { ...signed, header: { ...signed.header, creatorApproval: { ...approval, publickey: [otherAddress] } } };
        assert.equal(verifyCreatorSignature(otherSigner, detached), false, 'the key of the named address is not supplied');
        const otherKey = { ...detached, publicKeys: { [creatorAddress]: { keysource: 'key' as const, publickey: otherPair.publickey, scheme: otherPair.scheme } } };
        assert.equal(verifyCreatorSignature(signed, otherKey), false, 'the supplied key does not give the address');
        const otherScheme: Block = { ...signed, header: { ...signed.header, creatorApproval: { ...approval, scheme: SCHEME_SECP256K1_MLDSA65 } } };
        assert.equal(verifyCreatorSignature(otherScheme, detached), false);
        const noSignature = { ...signed, header: { ...signed.header, creatorApproval: { ...approval, signature: [] } } };
        assert.equal(verifyCreatorSignature(noSignature, detached), false);
        const otherHash = { ...signed, header: { ...signed.header, creatorApproval: { ...approval, signature: ['ab'.repeat(32)] } } };
        assert.equal(verifyCreatorSignature(otherHash, detached), false);
        const twoEntries = { ...signed, header: { ...signed.header, creatorApproval: { ...approval, signature: [approval.signature[0], approval.signature[0]] } } };
        assert.equal(verifyCreatorSignature(twoEntries, detached), false);
        assert.equal(verifyCreatorSignature(signed, { publicKeys: detached.publicKeys, signatures: {} }), false, 'the signatures are not supplied');
        assert.equal(verifyCreatorSignature(signed, { publicKeys: {}, signatures: detached.signatures }), false, 'the key is not supplied');
        const oneEntry = { ...detached, signatures: { [approval.signature[0]]: [entries[0]] } };
        assert.equal(verifyCreatorSignature(signed, oneEntry), false, 'the supplied signatures do not give the hash');
        // an approval that carries its key and signatures itself is not the form a block carries
        const full = { ...signed, header: { ...signed.header, creatorApproval: resolveEnvelope(approval, detached) } };
        assert.equal(verifyCreatorSignature(full, detached), false);

        // a block signed by another key pair verifies with that key
        const bySomeone = await signBlockAsCreator(unsigned, 'someone', otherPair);
        assert.deepEqual(bySomeone.block.header.creatorApproval.publickey, [otherAddress]);
        assert.deepEqual(bySomeone.detached.publicKeys[otherAddress].publickey, otherPair.publickey);
        assert.equal(verifyCreatorSignature(bySomeone.block, bySomeone.detached), true);
        assert.equal(verifyCreatorSignature(bySomeone.block, detached), false);
        assert.equal(verifyCreatorSignature(bySomeone.block, mergeDetached(detached, bySomeone.detached)), true, 'one collection for several signers');

        // a scheme the protocol version of the header does not accept signs no block and approves none
        for (const scheme of [SCHEME_SECP256K1, SCHEME_ED25519, SCHEME_SECP256K1_MLDSA65] as const) {
            await assert.rejects(signBlockAsCreator(unsigned, 'someone', createKeyPair(scheme)), (err: unknown) => err instanceof Error && err.message === `The signature scheme "${scheme}" is not accepted by protocol version 1`);
        }
        // and the accepted scheme signs no block of a version that has no list of schemes
        const otherVersion: Block = { ...unsigned, header: { ...unsigned.header, version: 2 } };
        await assert.rejects(signBlockAsCreator(otherVersion, vectors.creatorId, KEY), /is not accepted by protocol version 2/);
        assert.equal(verifyCreatorSignature({ ...signed, header: { ...signed.header, version: 2 } }, detached), false);
        assert.equal(signed.header.version, 1);

        // parentHash and the set attestation are under both the hash and the creator signature
        const otherParent = { ...signed, header: { ...signed.header, parentHash: 'ab'.repeat(32) } };
        assert.notEqual(computeBlockHash(otherParent), computeBlockHash(signed));
        assert.equal(verifyCreatorSignature(otherParent, detached), false);
        const flipped = { ...signed.header.attestation, verdicts: signed.header.attestation.verdicts.map((d, i) => (i === 0 ? { ...d, valid: !d.valid } : d)) };
        const otherVerdict = { ...signed, header: { ...signed.header, attestation: flipped } };
        assert.notEqual(computeBlockHash(otherVerdict), computeBlockHash(signed));
        assert.equal(verifyCreatorSignature(otherVerdict, detached), false);
        const otherAttester = { ...signed, header: { ...signed.header, attestation: { ...signed.header.attestation, signature: ['AA' + signed.header.attestation.signature[0].slice(2)] } } };
        assert.notEqual(computeBlockHash(otherAttester), computeBlockHash(signed));
        assert.equal(verifyCreatorSignature(otherAttester, detached), false);
    });

    it('encodes little-endian integers as the node does', () => {
        assert.equal(bytesToHex(encodeU32LE(0x12345678)), '78563412');
        assert.equal(bytesToHex(encodeU32LE(CHAIN_ID.DEVNET_1)), '04000000');
        assert.equal(bytesToHex(encodeU64LE(BigInt('0x123456789ABCDEF0'))), 'f0debc9a78563412');
        assert.throws(() => encodeU32LE(-1), /valid u32/);
        assert.throws(() => encodeU32LE(0x100000000), /valid u32/);
        assert.throws(() => encodeU64LE(BigInt(-1)), /valid u64/);
    });
});

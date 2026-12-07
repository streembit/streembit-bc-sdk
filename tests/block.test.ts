// Block hash and creator signature against the vectors of tests/block-vectors.json, for the scheme secp256k1: the
// creator approval is a signature envelope, the transaction signatures and the attestation carry placeholders.
// The tiny and huge cases carry amounts that decimal.js would print in exponent form under its default
// toExpNeg/toExpPos, so they fail if the decimal configuration regresses.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { SCHEME_SECP256K1, SCHEME_SECP256K1_MLDSA65 } from 'streembit-bc-types';
import type { Block, TxSignParam } from 'streembit-bc-types';
import { computeBlockHash, createCreatorSignaturePreimage, getTotalValue, signBlockAsCreator, verifyCreatorSignature } from '../src/block';
import { bytesToHex, blake2b256, encodeU32LE, encodeU64LE, createKeyPair, isKeyPair } from '../src/index';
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
            assert.deepEqual(v.block.header.creatorApproval.signature, v.signature);
            assert.deepEqual(v.block.header.creatorApproval.publickey, KEY.publickey);
            assert.equal(v.block.header.creatorApproval.scheme, SCHEME_SECP256K1);
            assert.equal(verifyCreatorSignature(v.block), true);
        });
    }

    it('signs a block so that verifyCreatorSignature accepts it, and rejects tampering', async () => {
        assert.ok(isKeyPair(KEY));
        const unsigned: Block = { ...cases.plain.block, header: { ...cases.plain.block.header, creatorApproval: { creatorId: '', keysource: 'key', publickey: [], scheme: SCHEME_SECP256K1, signature: [], signaturesource: 'signature' } } };
        const signed = await signBlockAsCreator(unsigned, vectors.creatorId, KEY);
        assert.deepEqual(Object.keys(signed.header.creatorApproval), ['creatorId', 'keysource', 'publickey', 'scheme', 'signature', 'signaturesource']);
        assert.equal(signed.header.creatorApproval.creatorId, vectors.creatorId);
        assert.deepEqual(signed.header.creatorApproval.publickey, KEY.publickey);
        assert.equal(signed.header.creatorApproval.scheme, SCHEME_SECP256K1);
        assert.equal(signed.header.creatorApproval.signature.length, 1);
        assert.notDeepEqual(signed.header.creatorApproval.signature, cases.plain.signature, 'a new signature of the same block differs');
        assert.equal(verifyCreatorSignature(signed), true);
        assert.equal(computeBlockHash(signed), computeBlockHash(unsigned), 'the creator approval is not part of the hash');

        const otherAmount = { ...signed, transactions: [{ ...signed.transactions[0], amount: '6' }, ...signed.transactions.slice(1)] } as Block;
        assert.equal(verifyCreatorSignature(otherAmount), false);
        const otherCreator = { ...signed, header: { ...signed.header, creatorApproval: { ...signed.header.creatorApproval, creatorId: 'someone' } } };
        assert.equal(verifyCreatorSignature(otherCreator), false);
        const otherKey = { ...signed, header: { ...signed.header, creatorApproval: { ...signed.header.creatorApproval, publickey: createKeyPair(SCHEME_SECP256K1).publickey } } };
        assert.equal(verifyCreatorSignature(otherKey), false);
        const otherScheme: Block = { ...signed, header: { ...signed.header, creatorApproval: { ...signed.header.creatorApproval, scheme: SCHEME_SECP256K1_MLDSA65 } } };
        assert.equal(verifyCreatorSignature(otherScheme), false);
        const noSignature = { ...signed, header: { ...signed.header, creatorApproval: { ...signed.header.creatorApproval, signature: [] } } };
        assert.equal(verifyCreatorSignature(noSignature), false);
        const twoSignatures = { ...signed, header: { ...signed.header, creatorApproval: { ...signed.header.creatorApproval, signature: [signed.header.creatorApproval.signature[0], signed.header.creatorApproval.signature[0]] } } };
        assert.equal(verifyCreatorSignature(twoSignatures), false);
        assert.equal(verifyCreatorSignature(unsigned), false);
        // an approval whose key or signature is not carried is not resolved: verify throws for it
        const byLocation = { ...signed, header: { ...signed.header, creatorApproval: { ...signed.header.creatorApproval, keysource: 'location' as const } } };
        assert.throws(() => verifyCreatorSignature(byLocation), /not resolved/);

        // a block signed by another key pair verifies with that key
        const other = createKeyPair(SCHEME_SECP256K1);
        const bySomeone = await signBlockAsCreator(unsigned, 'someone', other);
        assert.deepEqual(bySomeone.header.creatorApproval.publickey, other.publickey);
        assert.equal(verifyCreatorSignature(bySomeone), true);

        // parentHash and the set attestation are under both the hash and the creator signature
        const otherParent = { ...signed, header: { ...signed.header, parentHash: 'ab'.repeat(32) } };
        assert.notEqual(computeBlockHash(otherParent), computeBlockHash(signed));
        assert.equal(verifyCreatorSignature(otherParent), false);
        const flipped = { ...signed.header.attestation, verdicts: signed.header.attestation.verdicts.map((d, i) => (i === 0 ? { ...d, valid: !d.valid } : d)) };
        const otherVerdict = { ...signed, header: { ...signed.header, attestation: flipped } };
        assert.notEqual(computeBlockHash(otherVerdict), computeBlockHash(signed));
        assert.equal(verifyCreatorSignature(otherVerdict), false);
        const otherAttester = { ...signed, header: { ...signed.header, attestation: { ...signed.header.attestation, signature: ['AA' + signed.header.attestation.signature[0].slice(2)] } } };
        assert.notEqual(computeBlockHash(otherAttester), computeBlockHash(signed));
        assert.equal(verifyCreatorSignature(otherAttester), false);
    });

    it('encodes little-endian integers as the node does', () => {
        assert.equal(bytesToHex(encodeU32LE(0x12345678)), '78563412');
        assert.equal(bytesToHex(encodeU32LE(1337)), '39050000');
        assert.equal(bytesToHex(encodeU64LE(BigInt('0x123456789ABCDEF0'))), 'f0debc9a78563412');
        assert.throws(() => encodeU32LE(-1), /valid u32/);
        assert.throws(() => encodeU32LE(0x100000000), /valid u32/);
        assert.throws(() => encodeU64LE(BigInt(-1)), /valid u64/);
    });
});

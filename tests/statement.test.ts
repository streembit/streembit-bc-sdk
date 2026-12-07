/**
 * Off-chain contract statements: the canonical string, signing and verification, and the sale acceptance of the
 * external payment contract built on them. The contract verifies the same hex through the sandbox's crypto.verify,
 * which is the SDK's verify, so a statement that verifies here verifies there.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
    contractStatementPreimage, contractStatementHex, signContractStatement, verifyContractStatement,
    signSaleAcceptance, verifySaleAcceptance, createKeyPair, createUserAddress, verify, encodePublicKey, decodePublicKey, bytesToHex, utf8ToBytes
} from '../src/index';
import { SALE_ACCEPTANCE_KIND, SCHEME_SECP256K1, SCHEME_SECP256K1_MLDSA65 } from 'streembit-bc-types';

const CID = 'CB3CFEe4VomJTFPaCmZt2uageVKGMmXR8nZypgfsqpEoMa5jHoCZ';

describe('contract statements', () => {
    it('builds the canonical string with the kind, chain id, contract id and the fields in order', () => {
        const preimage = contractStatementPreimage({ kind: 'TEST-KIND', chainId: 1337, cid: CID, fields: ['a', 'b', 'c'] });
        assert.equal(preimage, `TEST-KIND|1337|${CID}|a|b|c`);
        assert.equal(contractStatementHex({ kind: 'TEST-KIND', chainId: 1337, cid: CID, fields: ['a'] }), bytesToHex(utf8ToBytes(`TEST-KIND|1337|${CID}|a`)));
    });

    it('refuses a field with the separator, an empty field and a bad chain id', () => {
        assert.throws(() => contractStatementPreimage({ kind: 'K', chainId: 1337, cid: CID, fields: ['x|y'] }), /must not contain/);
        assert.throws(() => contractStatementPreimage({ kind: 'K', chainId: 1337, cid: CID, fields: [''] }), /required/);
        assert.throws(() => contractStatementPreimage({ kind: 'K', chainId: 0, cid: CID, fields: ['a'] }), /chainId/);
    });

    it('signs with a key whose public key string is one of the fields and verifies; any changed field fails', async () => {
        const key = createKeyPair(SCHEME_SECP256K1);
        const keyString = encodePublicKey(key);
        assert.equal(keyString.length, 82);
        assert.equal(keyString[0], 'P');
        assert.ok(!keyString.includes('|'));
        const signed = await signContractStatement({ kind: 'TEST-KIND', chainId: 1337, cid: CID, fields: ['vote', keyString, 'yes'] }, key);
        assert.deepEqual(Object.keys(signed.signature), ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource']);
        assert.deepEqual(signed.signature.publickey, key.publickey);
        assert.equal(signed.signature.scheme, SCHEME_SECP256K1);
        assert.equal(signed.signature.signature.length, 1);
        assert.equal(verifyContractStatement(signed), true);
        assert.equal(verifyContractStatement({ ...signed, fields: ['vote', keyString, 'no'] }), false);
        assert.equal(verifyContractStatement({ ...signed, chainId: 1 }), false);
        assert.equal(verifyContractStatement({ ...signed, cid: 'C' + CID.slice(1) + 'x' }), false);
        assert.equal(verifyContractStatement({ ...signed, kind: 'OTHER' }), false);
        assert.equal(verifyContractStatement({ ...signed, signature: { ...signed.signature, scheme: SCHEME_SECP256K1_MLDSA65 } }), false);
        assert.equal(verifyContractStatement({ ...signed, signature: { ...signed.signature, signature: [] } }), false);
        assert.equal(verifyContractStatement({ ...signed, signature: { ...signed.signature, keysource: 'location' } }), false, 'a key that is not carried');
        // the plain verify over the same hex is what the contract calls through the sandbox, with the key read from the field
        const fromField = decodePublicKey(signed.fields[1]);
        assert.equal(verify(contractStatementHex(signed), { ...fromField, signature: signed.signature.signature, signaturesource: 'signature' }), true);
    });

    it('refuses a statement whose envelope key is not among the fields', async () => {
        const key = createKeyPair(SCHEME_SECP256K1);
        const other = createKeyPair(SCHEME_SECP256K1);
        const signed = await signContractStatement({ kind: 'TEST-KIND', chainId: 1337, cid: CID, fields: ['vote', encodePublicKey(key), 'yes'] }, key);
        // another signer's valid envelope over its own string: its key is not one of the fields
        const forged = await signContractStatement({ kind: 'TEST-KIND', chainId: 1337, cid: CID, fields: ['vote', encodePublicKey(other), 'yes'] }, other);
        assert.equal(verifyContractStatement({ ...signed, signature: forged.signature }), false);
        // the entry of the key among the fields is not the public key string
        await assert.rejects(signContractStatement({ kind: 'K', chainId: 1337, cid: CID, fields: [key.publickey[0]] }, key), /must be one of the statement fields/);
    });

    it('refuses to sign when the signer key is not among the fields', async () => {
        const key = createKeyPair(SCHEME_SECP256K1);
        await assert.rejects(signContractStatement({ kind: 'K', chainId: 1337, cid: CID, fields: ['a'] }, key), /must be one of the statement fields/);
    });
});

describe('sale acceptance', () => {
    const refund = 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx';

    it('derives the buyer address from the key, builds the contract string and verifies', async () => {
        const buyer = createKeyPair(SCHEME_SECP256K1);
        const saleId = 'ab'.repeat(32);
        const signed = await signSaleAcceptance({ chainId: 1337, cid: CID, saleId, btcRefundAddress: refund }, buyer);
        assert.equal(signed.buyerPublicKey, encodePublicKey(buyer));
        assert.equal(signed.buyerAddress, createUserAddress(buyer));
        assert.deepEqual(signed.signature.publickey, buyer.publickey);
        assert.equal(signed.signature.scheme, SCHEME_SECP256K1);
        assert.equal(verifySaleAcceptance(signed), true);
        const expected = `${SALE_ACCEPTANCE_KIND}|1337|${CID}|${saleId}|${signed.buyerAddress}|${signed.buyerPublicKey}|${refund}`;
        assert.equal(verify(bytesToHex(utf8ToBytes(expected)), signed.signature), true);
    });

    it('refuses an acceptance whose credited address is not the key address, or whose fields changed', async () => {
        const buyer = createKeyPair(SCHEME_SECP256K1);
        const other = createKeyPair(SCHEME_SECP256K1);
        const signed = await signSaleAcceptance({ chainId: 1337, cid: CID, saleId: 'cd'.repeat(32), btcRefundAddress: refund }, buyer);
        assert.equal(verifySaleAcceptance({ ...signed, buyerAddress: createUserAddress(other) }), false);
        assert.equal(verifySaleAcceptance({ ...signed, buyerPublicKey: encodePublicKey(other) }), false);
        assert.equal(verifySaleAcceptance({ ...signed, btcRefundAddress: refund.toUpperCase() }), false);
        assert.equal(verifySaleAcceptance({ ...signed, saleId: 'ef'.repeat(32) }), false);
        const changed = signed.signature.signature[0].replace(/.$/, c => (c === 'A' ? 'B' : 'A'));
        assert.equal(verifySaleAcceptance({ ...signed, signature: { ...signed.signature, signature: [changed] } }), false);
        // another buyer's whole envelope: its key is not buyerPublicKey
        const otherSigned = await signSaleAcceptance({ chainId: 1337, cid: CID, saleId: 'cd'.repeat(32), btcRefundAddress: refund }, other);
        assert.equal(verifySaleAcceptance({ ...signed, signature: otherSigned.signature }), false);
    });
});

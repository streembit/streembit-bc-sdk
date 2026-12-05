/**
 * Off-chain contract statements: the canonical string, signing and verification, and the sale acceptance of the
 * external payment contract built on them. The contract verifies the same hex through the sandbox's crypto.verify,
 * which is the SDK's verify, so a statement that verifies here verifies there.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
    contractStatementPreimage, contractStatementHex, signContractStatement, verifyContractStatement,
    signSaleAcceptance, verifySaleAcceptance, generateKeyPair, createUserAddress, verify, joinPublicKey, bytesToHex, utf8ToBytes
} from '../src/index';
import { SALE_ACCEPTANCE_KIND, SCHEME_SECP256K1_MLDSA65 } from 'streembit-bc-types';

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

    it('signs with a key that, joined, is one of the fields and verifies; any changed field fails', () => {
        const key = generateKeyPair();
        const joined = joinPublicKey(key.publicKey);
        assert.equal(joined.length, 2670);
        const signed = signContractStatement({ kind: 'TEST-KIND', chainId: 1337, cid: CID, fields: ['vote', joined, 'yes'] }, key.privateKey, key.mldsaSeed);
        assert.deepEqual(signed.signature.publickey, key.publicKey);
        assert.equal(signed.signature.scheme, SCHEME_SECP256K1_MLDSA65);
        assert.equal(signed.signature.signature.length, 2);
        assert.equal(verifyContractStatement(signed), true);
        assert.equal(verifyContractStatement({ ...signed, fields: ['vote', joined, 'no'] }), false);
        assert.equal(verifyContractStatement({ ...signed, chainId: 1 }), false);
        assert.equal(verifyContractStatement({ ...signed, cid: 'C' + CID.slice(1) + 'x' }), false);
        assert.equal(verifyContractStatement({ ...signed, kind: 'OTHER' }), false);
        assert.equal(verifyContractStatement({ ...signed, signature: { ...signed.signature, scheme: 'secp256k1' } }), false);
        assert.equal(verifyContractStatement({ ...signed, signature: { ...signed.signature, signature: [signed.signature.signature[0]] } }), false);
        // the plain verify over the same hex is what the contract calls through the sandbox
        assert.equal(verify(contractStatementHex(signed), signed.signature.signature, key.publicKey), true);
    });

    it('refuses a statement whose envelope key is not among the fields', () => {
        const key = generateKeyPair();
        const other = generateKeyPair();
        const signed = signContractStatement({ kind: 'TEST-KIND', chainId: 1337, cid: CID, fields: ['vote', joinPublicKey(key.publicKey), 'yes'] }, key.privateKey, key.mldsaSeed);
        // another signer's valid envelope over the same string: its keys are not one of the fields
        const forged = signContractStatement({ kind: 'TEST-KIND', chainId: 1337, cid: CID, fields: ['vote', joinPublicKey(other.publicKey), 'yes'] }, other.privateKey, other.mldsaSeed);
        assert.equal(verifyContractStatement({ ...signed, signature: forged.signature }), false);
        // only the secp256k1 key among the fields is not the signer's key
        assert.throws(() => signContractStatement({ kind: 'K', chainId: 1337, cid: CID, fields: [key.publicKey[0]] }, key.privateKey, key.mldsaSeed), /must be one of the statement fields/);
    });

    it('refuses to sign when the signer key is not among the fields', () => {
        const key = generateKeyPair();
        assert.throws(() => signContractStatement({ kind: 'K', chainId: 1337, cid: CID, fields: ['a'] }, key.privateKey, key.mldsaSeed), /must be one of the statement fields/);
    });
});

describe('sale acceptance', () => {
    const refund = 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx';

    it('derives the buyer address from the keys, builds the contract string and verifies', () => {
        const buyer = generateKeyPair();
        const saleId = 'ab'.repeat(32);
        const signed = signSaleAcceptance({ chainId: 1337, cid: CID, saleId, btcRefundAddress: refund }, buyer.privateKey, buyer.mldsaSeed);
        assert.equal(signed.buyerPublicKey, joinPublicKey(buyer.publicKey));
        assert.equal(signed.buyerAddress, createUserAddress(buyer.publicKey));
        assert.deepEqual(signed.signature.publickey, buyer.publicKey);
        assert.equal(signed.signature.scheme, SCHEME_SECP256K1_MLDSA65);
        assert.equal(verifySaleAcceptance(signed), true);
        const expected = `${SALE_ACCEPTANCE_KIND}|1337|${CID}|${saleId}|${signed.buyerAddress}|${signed.buyerPublicKey}|${refund}`;
        assert.equal(verify(bytesToHex(utf8ToBytes(expected)), signed.signature.signature, buyer.publicKey), true);
    });

    it('refuses an acceptance whose credited address is not the key address, or whose fields changed', () => {
        const buyer = generateKeyPair();
        const other = generateKeyPair();
        const signed = signSaleAcceptance({ chainId: 1337, cid: CID, saleId: 'cd'.repeat(32), btcRefundAddress: refund }, buyer.privateKey, buyer.mldsaSeed);
        assert.equal(verifySaleAcceptance({ ...signed, buyerAddress: createUserAddress(other.publicKey) }), false);
        assert.equal(verifySaleAcceptance({ ...signed, buyerPublicKey: joinPublicKey(other.publicKey) }), false);
        assert.equal(verifySaleAcceptance({ ...signed, btcRefundAddress: refund.toUpperCase() }), false);
        assert.equal(verifySaleAcceptance({ ...signed, saleId: 'ef'.repeat(32) }), false);
        const ecdsa = signed.signature.signature[0].replace(/.$/, c => (c === '0' ? '1' : '0'));
        assert.equal(verifySaleAcceptance({ ...signed, signature: { ...signed.signature, signature: [ecdsa, signed.signature.signature[1]] } }), false);
        // another buyer's whole envelope: its keys are not buyerPublicKey
        const otherSigned = signSaleAcceptance({ chainId: 1337, cid: CID, saleId: 'cd'.repeat(32), btcRefundAddress: refund }, other.privateKey, other.mldsaSeed);
        assert.equal(verifySaleAcceptance({ ...signed, signature: otherSigned.signature }), false);
    });
});

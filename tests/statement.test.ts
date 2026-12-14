/**
 * Off-chain contract statements: the canonical string, signing and verification, and the sale acceptance of the
 * external payment contract built on them. The contract verifies the same hex through the sandbox's crypto.verify,
 * which is the SDK's verify, so a statement that verifies here verifies there.
 *
 * A statement carries no protocol version: it is signed and verified for the network stated with configureNetwork,
 * devnet in this file, and so with the scheme its protocol version accepts, ed25519+ml-dsa-65. The chain id inside
 * a statement is the registered one: the signers take none.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
    contractStatementPreimage, contractStatementHex, signContractStatement, verifyContractStatement,
    signSaleAcceptance, verifySaleAcceptance, createKeyPair, createUserAddress, verify, encodePublicKey, decodePublicKey, bytesToHex, utf8ToBytes,
    configureNetwork
} from '../src/index';
import { CHAIN_ID, SALE_ACCEPTANCE_KIND, SCHEME_ED25519, SCHEME_ED25519_MLDSA65, SCHEME_SECP256K1, SCHEME_SECP256K1_MLDSA65 } from 'streembit-bc-types';

// The network of this program, registered once; its chain is the first chain of devnet
configureNetwork('devnet');
const CHAIN = CHAIN_ID.DEVNET_1;

const CID = 'CB32h1bBLHmtxeM1m6ta4uDA4fz6v2r3odGJ3nN4NVMeinKQdGDG';

describe('contract statements', () => {
    it('builds the canonical string with the kind, chain id, contract id and the fields in order', () => {
        const preimage = contractStatementPreimage({ kind: 'TEST-KIND', chainId: CHAIN, cid: CID, fields: ['a', 'b', 'c'] });
        assert.equal(preimage, `TEST-KIND|${CHAIN}|${CID}|a|b|c`);
        assert.equal(contractStatementHex({ kind: 'TEST-KIND', chainId: CHAIN, cid: CID, fields: ['a'] }), bytesToHex(utf8ToBytes(`TEST-KIND|${CHAIN}|${CID}|a`)));
    });

    it('refuses a field with the separator, an empty field and a bad chain id', () => {
        assert.throws(() => contractStatementPreimage({ kind: 'K', chainId: CHAIN, cid: CID, fields: ['x|y'] }), /must not contain/);
        assert.throws(() => contractStatementPreimage({ kind: 'K', chainId: CHAIN, cid: CID, fields: [''] }), /required/);
        assert.throws(() => contractStatementPreimage({ kind: 'K', chainId: 0, cid: CID, fields: ['a'] }), /chainId/);
    });

    it('signs with a key whose public key string is one of the fields and verifies; any changed field fails', async () => {
        const key = createKeyPair(SCHEME_ED25519_MLDSA65);
        const keyString = encodePublicKey(key);
        assert.equal(keyString.length, 3221);
        assert.equal(keyString[0], 'P');
        assert.ok(!keyString.includes('|'));
        const signed = await signContractStatement({ kind: 'TEST-KIND', cid: CID, fields: ['vote', keyString, 'yes'] }, key);
        assert.deepEqual(Object.keys(signed.signature), ['keysource', 'publickey', 'scheme', 'signature', 'signaturesource']);
        assert.deepEqual(signed.signature.publickey, key.publickey);
        assert.equal(signed.signature.scheme, SCHEME_ED25519_MLDSA65);
        assert.equal(signed.signature.signature.length, 2);
        assert.equal(verifyContractStatement(signed), true);
        assert.equal(verifyContractStatement({ ...signed, fields: ['vote', keyString, 'no'] }), false);
        assert.equal(signed.chainId, CHAIN, 'the registered chain id, written by the signer');
        assert.equal(verifyContractStatement({ ...signed, chainId: CHAIN_ID.MAINNET }), false);
        assert.equal(verifyContractStatement({ ...signed, cid: 'C' + CID.slice(1) + 'x' }), false);
        assert.equal(verifyContractStatement({ ...signed, kind: 'OTHER' }), false);
        assert.equal(verifyContractStatement({ ...signed, signature: { ...signed.signature, scheme: SCHEME_SECP256K1_MLDSA65 } }), false);
        assert.equal(verifyContractStatement({ ...signed, signature: { ...signed.signature, signature: [] } }), false);
        assert.equal(verifyContractStatement({ ...signed, signature: { ...signed.signature, signature: [signed.signature.signature[0]] } }), false, 'one of the two entries');
        assert.equal(verifyContractStatement({ ...signed, signature: { ...signed.signature, keysource: 'location' } }), false, 'a key that is not carried');
        // the plain verify over the same hex is what the contract calls through the sandbox, with the key read from the field
        const fromField = decodePublicKey(signed.fields[1]);
        assert.equal(verify(contractStatementHex(signed), { ...fromField, signature: signed.signature.signature, signaturesource: 'signature' }), true);
    });

    it('refuses a statement whose envelope key is not among the fields', async () => {
        const key = createKeyPair(SCHEME_ED25519_MLDSA65);
        const other = createKeyPair(SCHEME_ED25519_MLDSA65);
        const signed = await signContractStatement({ kind: 'TEST-KIND', cid: CID, fields: ['vote', encodePublicKey(key), 'yes'] }, key);
        // another signer's valid envelope over its own string: its key is not one of the fields
        const forged = await signContractStatement({ kind: 'TEST-KIND', cid: CID, fields: ['vote', encodePublicKey(other), 'yes'] }, other);
        assert.equal(verifyContractStatement({ ...signed, signature: forged.signature }), false);
        // the entry of the key among the fields is not the public key string
        await assert.rejects(signContractStatement({ kind: 'K', cid: CID, fields: [key.publickey[0]] }, key), /must be one of the statement fields/);
    });

    it('a statement of a scheme the protocol version does not accept is neither signed nor verified', async () => {
        for (const scheme of [SCHEME_SECP256K1, SCHEME_ED25519] as const) {
            const key = createKeyPair(scheme);
            const statement = { kind: 'TEST-KIND', cid: CID, fields: ['vote', encodePublicKey(key), 'yes'] };
            await assert.rejects(signContractStatement(statement, key), (err: unknown) => err instanceof Error && err.message === `The signature scheme "${scheme}" is not accepted by protocol version 1`);
            await assert.rejects(signSaleAcceptance({ cid: CID, saleId: 'ab'.repeat(32), btcRefundAddress: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx' }, key), /is not accepted by protocol version 1/);
            // the envelope of an accepted signer under the other scheme name, and its key string among the fields
            const accepted = createKeyPair(SCHEME_ED25519_MLDSA65);
            const signed = await signContractStatement({ ...statement, fields: ['vote', encodePublicKey(accepted), 'yes'] }, accepted);
            assert.equal(verifyContractStatement(signed), true);
            assert.equal(verifyContractStatement({ ...signed, fields: statement.fields, signature: { ...signed.signature, publickey: key.publickey, scheme } }), false);
        }
    });

    it('a statement of another chain is refused, valid as its signature is', async () => {
        const key = createKeyPair(SCHEME_ED25519_MLDSA65);
        const statement = { kind: 'TEST-KIND', cid: CID, fields: ['vote', encodePublicKey(key), 'yes'] };
        // signed by a program registered for the second chain of devnet
        configureNetwork('devnet', CHAIN_ID.DEVNET_2);
        const elsewhere = await signContractStatement(statement, key);
        assert.equal(elsewhere.chainId, CHAIN_ID.DEVNET_2);
        assert.equal(verifyContractStatement(elsewhere), true);
        const acceptance = await signSaleAcceptance({ cid: CID, saleId: 'ab'.repeat(32), btcRefundAddress: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx' }, key);
        assert.equal(acceptance.chainId, CHAIN_ID.DEVNET_2);
        assert.equal(verifySaleAcceptance(acceptance), true);
        // received by a program registered for the first
        configureNetwork('devnet');
        assert.equal(verify(contractStatementHex(elsewhere), elsewhere.signature), true, 'the signature itself is valid');
        assert.equal(verifyContractStatement(elsewhere), false);
        assert.equal(verifySaleAcceptance(acceptance), false);
        // the chain id of this chain written over it does not verify either: it is inside the signed string
        assert.equal(verifyContractStatement({ ...elsewhere, chainId: CHAIN }), false);
        assert.equal(verifySaleAcceptance({ ...acceptance, chainId: CHAIN }), false);
    });

    it('refuses to sign when the signer key is not among the fields', async () => {
        const key = createKeyPair(SCHEME_ED25519_MLDSA65);
        await assert.rejects(signContractStatement({ kind: 'K', cid: CID, fields: ['a'] }, key), /must be one of the statement fields/);
    });
});

describe('sale acceptance', () => {
    const refund = 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx';

    it('derives the buyer address from the key, builds the contract string and verifies', async () => {
        const buyer = createKeyPair(SCHEME_ED25519_MLDSA65);
        const saleId = 'ab'.repeat(32);
        const signed = await signSaleAcceptance({ cid: CID, saleId, btcRefundAddress: refund }, buyer);
        assert.equal(signed.buyerPublicKey, encodePublicKey(buyer));
        assert.equal(signed.buyerAddress, createUserAddress(buyer));
        assert.deepEqual(signed.signature.publickey, buyer.publickey);
        assert.equal(signed.signature.scheme, SCHEME_ED25519_MLDSA65);
        assert.equal(verifySaleAcceptance(signed), true);
        const expected = `${SALE_ACCEPTANCE_KIND}|${CHAIN}|${CID}|${saleId}|${signed.buyerAddress}|${signed.buyerPublicKey}|${refund}`;
        assert.equal(verify(bytesToHex(utf8ToBytes(expected)), signed.signature), true);
    });

    it('refuses an acceptance whose credited address is not the key address, or whose fields changed', async () => {
        const buyer = createKeyPair(SCHEME_ED25519_MLDSA65);
        const other = createKeyPair(SCHEME_ED25519_MLDSA65);
        const signed = await signSaleAcceptance({ cid: CID, saleId: 'cd'.repeat(32), btcRefundAddress: refund }, buyer);
        assert.equal(verifySaleAcceptance({ ...signed, buyerAddress: createUserAddress(other) }), false);
        assert.equal(verifySaleAcceptance({ ...signed, buyerPublicKey: encodePublicKey(other) }), false);
        assert.equal(verifySaleAcceptance({ ...signed, btcRefundAddress: refund.toUpperCase() }), false);
        assert.equal(verifySaleAcceptance({ ...signed, saleId: 'ef'.repeat(32) }), false);
        // either entry of the signature changed
        for (const part of [0, 1]) {
            const entries = signed.signature.signature.map((entry, index) => (index === part ? entry.replace(/^./, c => (c === 'A' ? 'B' : 'A')) : entry));
            assert.equal(verifySaleAcceptance({ ...signed, signature: { ...signed.signature, signature: entries } }), false, `entry ${part}`);
        }
        // another buyer's whole envelope: its key is not buyerPublicKey
        const otherSigned = await signSaleAcceptance({ cid: CID, saleId: 'cd'.repeat(32), btcRefundAddress: refund }, other);
        assert.equal(verifySaleAcceptance({ ...signed, signature: otherSigned.signature }), false);
    });
});

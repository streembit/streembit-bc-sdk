/**
 * The network of a program: what the SDK does while none is stated, and after configureNetwork.
 *
 * This file states no network before its first group, so it shows the state every program starts in. node --test
 * runs each test file in its own process, so the network stated by another test file does not reach this one.
 *
 * Building a transaction, a contract address, sign, verify, the contract statements and the status read need the
 * registered network: none of them is given a chain id or a protocol version, and all of them throw while no network
 * is registered. A transaction that exists carries its version, a
 * block carries it in its header and a wallet file is created for a named network, so those work without one.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { CHAIN_ID, CHAIN_VERSION, NETWORKS, NETWORK_CHAIN_IDS, SCHEME_ED25519, SCHEME_ED25519_MLDSA65, SCHEME_SECP256K1 } from 'streembit-bc-types';
import type { Block, NetworkName, SignedContractStatement, TransactionSignature, TransferTransaction, TxSignParam } from 'streembit-bc-types';
import * as W from '../src/index';
import * as api from '../src/api';
import { signBlockAsCreator, verifyCreatorSignature } from '../src/block';
import { signForVersion } from '../src/versioned';

interface Vectors {
    mnemonic: string;
    hybrid: {
        accounts: { key: TxSignParam; address: string }[];
        signature: { dataHex: string; envelope: TransactionSignature };
        transfer: { tx: TransferTransaction; preimageHex: string; txid: string };
    };
}

const vectors = JSON.parse(readFileSync(path.join(__dirname, 'wallet-vectors.json'), 'utf8')) as Vectors;
const blockVectors = JSON.parse(readFileSync(path.join(__dirname, 'block-vectors.json'), 'utf8')) as { creatorId: string; key: TxSignParam; cases: Record<string, { block: Block }> };
const hybrid = vectors.hybrid;
const key = hybrid.accounts[0].key;
const CID = 'CB32h1bBLHmtxeM1m6ta4uDA4fz6v2r3odGJ3nN4NVMeinKQdGDG';
const REQUIRED = 'The network is required: state it once with configureNetwork. Nothing is built for an unknown network.';
/** A statement and its envelope, made by the internal signer with the protocol version given: no network is stated for it */
const STATEMENT = { kind: 'TEST-KIND', cid: CID, fields: ['vote', W.encodePublicKey(key), 'yes'] };
/** The statement of the first chain of devnet */
const signedStatement = async (): Promise<SignedContractStatement> => {
    const statement = { ...STATEMENT, chainId: CHAIN_ID.DEVNET_1 };
    return { ...statement, signature: await signForVersion(W.contractStatementHex(statement), key, 1) };
};
const says = (text: string) => (err: unknown): boolean => err instanceof Error && err.message === text;

describe('while no network is stated', () => {
    it('no network is stated when a program starts', () => {
        assert.equal(W.configuredNetwork(), '');
        assert.equal(W.configuredChainId(), 0);
    });

    it('a contract address is not made, and the read mirror and the faucet are not asked: each needs the registered chain', async () => {
        assert.throws(() => W.encodeContractAddress(W.hexToBytes('11'.repeat(32))), says(REQUIRED));
        assert.throws(() => W.createContractAddress('dist/node/smart-contracts/governance/governance_v1.js', { keysource: 'key', publickey: key.publickey, scheme: key.scheme }), says(REQUIRED));
        api.configureReadApi('http://127.0.0.1:9');
        api.configureApi('http://127.0.0.1:9');
        await assert.rejects(api.fetchStatus(), says(REQUIRED));
        await assert.rejects(api.requestFaucet(hybrid.accounts[0].address), says(REQUIRED));
        api.configureReadApi('');
        api.configureApi('');
    });

    it('sign and verify need no network: the signature scheme is the rule of the protocol version, not of a network', async () => {
        assert.ok(W.verify(hybrid.signature.dataHex, hybrid.signature.envelope));
        const envelope = await W.sign(hybrid.signature.dataHex, key);
        assert.equal(envelope.scheme, SCHEME_ED25519_MLDSA65);
        assert.ok(W.verify(hybrid.signature.dataHex, envelope));
        assert.equal(W.walletSchemeOf(), SCHEME_ED25519_MLDSA65);
        // a scheme the protocol version does not accept signs nothing
        await assert.rejects(W.sign(hybrid.signature.dataHex, W.createKeyPair(SCHEME_SECP256K1)), says('The signature scheme "secp256k1" is not accepted by protocol version 1'));
        assert.equal(W.configuredNetwork(), '');
    });

    it('a contract statement is neither signed nor verified, because it carries the chain id: every statement function says that the network is required', async () => {
        await assert.rejects(W.signContractStatement(STATEMENT, key), says(REQUIRED));
        await assert.rejects(W.signSaleAcceptance({ cid: CID, saleId: 'ab'.repeat(32), btcRefundAddress: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx' }, key), says(REQUIRED));
        // a valid statement is not answered as "not valid" because the program did not state its network
        const signed = await signedStatement();
        assert.throws(() => W.verifyContractStatement(signed), says(REQUIRED));
        assert.throws(() => W.verifySaleAcceptance({ chainId: CHAIN_ID.DEVNET_1, cid: CID, saleId: 'ab'.repeat(32), buyerAddress: hybrid.accounts[0].address, buyerPublicKey: W.encodePublicKey(key), btcRefundAddress: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', signature: signed.signature }), says(REQUIRED));
    });

    it('a transaction is not built: the builders take no chain id and have no network to take it from', () => {
        const v = hybrid.transfer.tx;
        assert.throws(() => W.buildTransferTx({ from: v.from, to: v.to, amount: v.amount, asset: v.asset, sequence: v.sequence }), says(REQUIRED));
        assert.throws(() => W.buildContractCallTx({ from: v.from, to: 'CB32h1bBLHmtxeM1m6ta4uDA4fz6v2r3odGJ3nN4NVMeinKQdGDG', method: 'query', codeHash: 'ab'.repeat(32), sandboxHash: 'cd'.repeat(32), sequence: 1 }), says(REQUIRED));
        // a version handed in is not read
        assert.throws(() => W.buildTransferTx({ version: 1, from: v.from, to: v.to, amount: v.amount, asset: v.asset, sequence: v.sequence } as W.TransferParams), says(REQUIRED));
    });

    it('a transaction that exists is signed and validated by the protocol version it carries', async () => {
        const v = hybrid.transfer.tx;
        assert.ok(W.validateTransactionSignatures(v).valid);
        const tx: TransferTransaction = { ...v, signature: [] };
        const submission = await W.signTransaction(tx, [key]);
        assert.ok(W.validateTransactionSignatures(W.resolveTransaction(submission.transaction, submission.detached)).valid);
        assert.equal((await W.getTxSignatures({ ...tx, signature: [] }, [key])).length, 1);
        assert.equal(W.computeTxId(v), hybrid.transfer.txid);
    });

    it('a block is signed and verified by the protocol version of its header', async () => {
        const block = blockVectors.cases.plain.block;
        // the vector's approval carries its key and signatures: the block carries the compact form of it
        const approval = W.detachEnvelope(block.header.creatorApproval);
        assert.equal(verifyCreatorSignature({ ...block, header: { ...block.header, creatorApproval: approval.envelope } }, approval.detached), true);
        const signed = await signBlockAsCreator(block, blockVectors.creatorId, blockVectors.key);
        assert.equal(verifyCreatorSignature(signed.block, signed.detached), true);
    });

    it('a wallet file is created for the network it names; keys, addresses and key strings need no network', async () => {
        // a light key derivation setting: the rules checked here do not depend on its strength
        const kdfParams = { N: 16, r: 1, p: 1, dkLen: 32 };
        const file = await W.createWalletFile(vectors.mnemonic, 'Wallet-File#2026', { network: 'devnet', kdfParams });
        assert.equal(file.scheme, SCHEME_ED25519_MLDSA65);
        assert.equal(await W.openWalletFile(file, 'Wallet-File#2026'), vectors.mnemonic);
        await assert.rejects(W.createWalletFile(vectors.mnemonic, 'Wallet-File#2026', { network: 'devnet', scheme: SCHEME_ED25519, kdfParams }), /is not accepted by protocol version 1/);
        assert.equal(W.deriveAccount(vectors.mnemonic, SCHEME_ED25519_MLDSA65, 0, 0).address, hybrid.accounts[0].address);
        for (const scheme of [SCHEME_ED25519_MLDSA65, SCHEME_ED25519, SCHEME_SECP256K1] as const) {
            const pair = W.createKeyPair(scheme);
            assert.ok(W.isKeyPair(pair));
            assert.deepEqual(W.keyPairOf(pair.keysecret, scheme), pair);
            assert.ok(W.isUserAddress(W.createUserAddress(pair)));
            assert.deepEqual(W.decodePublicKey(W.encodePublicKey(pair)).publickey, pair.publickey);
        }
        assert.equal(W.configuredNetwork(), '');
    });
});

describe('configureNetwork', () => {
    it('refuses a name that is not a network, and states nothing', () => {
        for (const name of ['regtest', 'Devnet', 'main', '', ' devnet']) {
            assert.throws(() => W.configureNetwork(name as NetworkName), says(`Unknown network "${name}": the networks are mainnet, testnet, devnet`));
        }
        assert.throws(() => W.configureNetwork(undefined as unknown as NetworkName), /Unknown network/);
        assert.throws(() => W.configureNetwork('toString' as NetworkName), /Unknown network "toString"/);
        // a chain id that is not one of the network's registers nothing either: the program stays unable to do anything
        for (const [network, id] of [['devnet', CHAIN_ID.MAINNET], ['mainnet', CHAIN_ID.TESTNET_1], ['testnet', CHAIN_ID.DEVNET_2], ['devnet', 99], ['devnet', 0]] as [NetworkName, number][]) {
            assert.throws(() => W.configureNetwork(network, id), says(`Unknown chain id "${id}" of ${network}: the chain ids of ${network} are ${NETWORK_CHAIN_IDS[network].join(', ')}`));
        }
        assert.equal(W.configuredChainId(), 0);
        const t = hybrid.transfer.tx;
        assert.throws(() => W.buildTransferTx({ from: t.from, to: t.to, amount: t.amount, asset: t.asset, sequence: t.sequence }), says(REQUIRED));
        assert.equal(W.configuredNetwork(), '');
    });

    it('states the network: transactions are then built for its chain, with the protocol version of the SDK', async () => {
        for (const network of NETWORKS) {
            W.configureNetwork(network);
            assert.equal(W.configuredNetwork(), network);
            assert.ok(W.verify(hybrid.signature.dataHex, hybrid.signature.envelope), network);
            const envelope = await W.sign(hybrid.signature.dataHex, key);
            assert.equal(envelope.scheme, SCHEME_ED25519_MLDSA65);
            assert.ok(W.verify(hybrid.signature.dataHex, envelope), network);
            await assert.rejects(W.sign(hybrid.signature.dataHex, W.createKeyPair(SCHEME_SECP256K1)), says('The signature scheme "secp256k1" is not accepted by protocol version 1'));
        }
        // a transaction is built with the protocol version, the same on every network
        const v = hybrid.transfer.tx;
        for (const network of NETWORKS) {
            W.configureNetwork(network);
            const tx = W.buildTransferTx({ from: v.from, to: v.to, amount: v.amount, asset: v.asset, sequence: v.sequence, timestamp: v.timestamp, salt: v.salt });
            assert.equal(tx.version, CHAIN_VERSION.V1, network);
            assert.equal(tx.chainId, NETWORK_CHAIN_IDS[network][0], network);
            assert.equal(W.configuredChainId(), NETWORK_CHAIN_IDS[network][0], network);
            // the vectors are of the first chain of devnet
            assert.equal(W.serializeForSigning(tx) === hybrid.transfer.preimageHex, network === 'devnet', network);
            const submission = await W.signTransaction(tx, [key]);
            assert.ok(W.validateTransactionSignatures(W.resolveTransaction(submission.transaction, submission.detached)).valid, network);
        }
        // the second chain of a network, named at the registration
        W.configureNetwork('testnet', CHAIN_ID.TESTNET_2);
        assert.equal(W.configuredChainId(), CHAIN_ID.TESTNET_2);
        assert.equal(W.buildTransferTx({ from: v.from, to: v.to, amount: v.amount, asset: v.asset, sequence: v.sequence }).chainId, CHAIN_ID.TESTNET_2);
        assert.equal(W.verifyContractStatement(await signedStatement()), false, 'a statement of another chain');
        W.configureNetwork('devnet');
        // the statement that was refused while no network was stated
        assert.equal(W.verifyContractStatement(await signedStatement()), true);
        assert.equal(W.verifyContractStatement(await W.signContractStatement(STATEMENT, key)), true);
    });
});

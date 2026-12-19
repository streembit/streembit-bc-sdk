/**
 * The API client against local HTTP servers that answer like the Accountable Node and a read mirror are
 * expected to, and the routing of each call to the node address or the read address. The last group is the
 * address discovery of a wallet, against a mirror that reports chosen addresses as used.
 */
import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { Server, IncomingMessage, ServerResponse } from 'node:http';

import { ContractLocation, CHAIN_ID, SCHEME_ED25519, SCHEME_ED25519_MLDSA65, SCHEME_SECP256K1 } from 'streembit-bc-types';
import type { NetworkName, SignerPublicKey, SignatureEnvelope, SignatureScheme, TransactionSubmission } from 'streembit-bc-types';

import * as api from '../src/api';
import { hexToBytes, deriveAddressOnly, ADDRESS_GAP_LIMIT, configureNetwork, buildContractCallTx, encodeDeterministicJSON, createKeyPair, createUserAddress, signTransaction, getTxSignatures, combineTxWithSigs, computeTxId } from '../src';
import type { WalletMetadata } from '../src';

// The network of this program, registered once: the first chain of devnet. The mirrors of these tests serve it.
configureNetwork('devnet');

const ACCOUNT = 'SMwB3Yytvt11n79jTCBwfComY8CsBsxjd3';
/** A stand-in for a signed transaction with its detached part; the client sends it as deterministic JSON and reads nothing of it */
const submissionOf = (transaction: Record<string, unknown>): TransactionSubmission => ({ transaction, detached: { publicKeys: {}, signatures: {} } }) as unknown as TransactionSubmission;
const SUBMISSION = submissionOf({ type: 'transfer' });
const CONTRACT = 'CPnsvUmZ6imsKM1QYi5Bbi3cG2UUY5Dgm2';

let server: Server;
let lastBody = '';
/** The location the node-like server reports for CONTRACT */
let contractLocation: unknown = 'file_system';

/** Answers like the node; records the paths it was asked, for the routing tests. */
function handle(req: IncomingMessage, res: ServerResponse, hits: string[] = []): void {
    hits.push(`${req.method} ${req.url}`);
    let data = '';
    req.on('data', chunk => { data += chunk; });
    req.on('end', () => {
        lastBody = data;
        const url = req.url || '';
        const reply = (status: number, body: unknown): void => {
            res.writeHead(status, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(body));
        };
        if (url === '/api/v1/status') return reply(200, { chainId: CHAIN_ID.DEVNET_1, version: 1, network: 'devnet', height: 42, tip: 'ab'.repeat(32) });
        if (url === `/api/v1/accounts/${ACCOUNT}`) return reply(200, { address: ACCOUNT, balance: '12.5', sequence: 3 });
        if (url === `/api/v1/accounts/${ACCOUNT}/transactions?limit=2`) return reply(200, { transactions: [{ txid: 'a1', type: 'transfer', from: ACCOUNT, to: CONTRACT, amount: 1, timestamp: 5 }, 'junk'] });
        if (url === `/api/v1/accounts/${ACCOUNT}/transactions?limit=3`) return reply(200, { transactions: [{ txid: 'a2', type: 'transfer', from: ACCOUNT, to: CONTRACT, amount: '0.1', timestamp: 6, fee: { amount: '0.01', asset: 'SBRIT' } }, { txid: 'a3', type: 'mint', from: '', to: ACCOUNT, amount: '5', timestamp: 5, fee: null }] });
        if (url === `/api/v1/accounts/${ACCOUNT}/transactions?limit=4`) return reply(200, { transactions: [{ txid: 'a4', type: 'transfer', from: ACCOUNT, to: CONTRACT, amount: '0.1', timestamp: 6, fee: { amount: '0.01' } }] });
        if (url === `/api/v1/accounts/${ACCOUNT}/transactions?limit=5`) return reply(200, { transactions: [{ txid: 'a5', type: 'transfer', from: ACCOUNT, to: CONTRACT, amount: '0.1', timestamp: 6, fee: '0.01' }] });
        if (url === `/api/v1/contracts/${CONTRACT}`) return reply(200, { cid: CONTRACT, codeHash: 'ab', sandboxHash: 'cd', location: contractLocation });
        if (url === '/api/v1/transactions' && req.method === 'POST') return reply(200, { txid: 'f'.repeat(64), status: 'included' });
        if (url === '/api/v1/accounts/bad') return reply(200, { address: 'bad' });
        if (url === '/api/v1/accounts/html') { res.writeHead(200, { 'Content-Type': 'text/html' }); res.end('<html>'); return; }
        reply(404, { error: 'not found' });
    });
}

describe('Accountable Node API client', () => {
    before(async () => {
        server = createServer(handle);
        await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
        const address = server.address();
        if (!address || typeof address === 'string') throw new Error('server has no port');
        api.configureApi(`http://127.0.0.1:${address.port}/`);
        api.configureReadApi(`http://127.0.0.1:${address.port}/`);
    });

    after(async () => {
        api.configureReadApi('');
        await new Promise<void>(resolve => server.close(() => resolve()));
    });

    it('strips the trailing slash of the base URL', () => {
        assert.ok(!api.apiBaseUrl().endsWith('/'));
    });

    it('reads status, account, transactions and contract metadata', async () => {
        // what the mirror reports about itself, as information: the program builds nothing from it
        assert.deepEqual(await api.fetchStatus(), { chainId: CHAIN_ID.DEVNET_1, version: 1, network: 'devnet', height: 42, tip: 'ab'.repeat(32) });
        assert.deepEqual(await api.fetchAccount(ACCOUNT), { address: ACCOUNT, balance: '12.5', sequence: 3 });
        const list = await api.fetchTransactions(ACCOUNT, 2);
        assert.equal(list.length, 1);
        assert.equal(list[0].amount, '1');
        assert.equal(list[0].method, undefined);
        assert.deepEqual(await api.fetchContract(CONTRACT), { cid: CONTRACT, codeHash: 'ab', sandboxHash: 'cd', location: 'file_system' });
    });

    it('reads the location of a contract as one of ContractLocation and refuses an answer with another value', async () => {
        try {
            contractLocation = ContractLocation.VM;
            assert.equal((await api.fetchContract(CONTRACT)).location, ContractLocation.VM);
            contractLocation = ContractLocation.FS;
            assert.equal((await api.fetchContract(CONTRACT)).location, ContractLocation.FS);
            for (const unknown of ['somewhere', 'FILE_SYSTEM', '']) {
                contractLocation = unknown;
                await assert.rejects(api.fetchContract(CONTRACT), (err: unknown) => err instanceof api.ApiError && /"location"/.test(err.message), JSON.stringify(unknown));
            }
            contractLocation = 7;
            await assert.rejects(api.fetchContract(CONTRACT), (err: unknown) => err instanceof api.ApiError && /"location"/.test(err.message));
        } finally {
            contractLocation = 'file_system';
        }
    });

    it('reads the fee of each transaction of an address, and none for a transaction that paid none', async () => {
        const list = await api.fetchTransactions(ACCOUNT, 3);
        assert.deepEqual(list.map(item => item.fee), [{ amount: '0.01', asset: 'SBRIT' }, undefined]);
        // a mirror that sends no fee at all: the field is absent, nothing fails
        assert.equal((await api.fetchTransactions(ACCOUNT, 2))[0].fee, undefined);
        // a fee that cannot be read is refused, never shown as no fee
        await assert.rejects(api.fetchTransactions(ACCOUNT, 4), (err: unknown) => err instanceof api.ApiError && /transactions fee has no "asset" field/.test(err.message));
        await assert.rejects(api.fetchTransactions(ACCOUNT, 5), (err: unknown) => err instanceof api.ApiError && /fee that is not an object/.test(err.message));
    });

    it('submits the transaction with its detached part as deterministic JSON in the request body', async () => {
        const result = await api.submitTransaction(SUBMISSION);
        assert.equal(result.txid, 'f'.repeat(64));
        assert.equal(result.status, 'included');
        assert.equal(lastBody, '{"detached":{"publicKeys":{},"signatures":{}},"transaction":{"type":"transfer"}}');
    });

    it('reports missing fields, non-JSON bodies and HTTP errors as ApiError', async () => {
        await assert.rejects(api.fetchAccount('bad'), (err: unknown) => err instanceof api.ApiError && /"balance"/.test(err.message));
        await assert.rejects(api.fetchAccount('html'), (err: unknown) => err instanceof api.ApiError && err.status === 200);
        await assert.rejects(api.fetchContract('missing'), (err: unknown) => err instanceof api.ApiError && err.status === 404 && /not found/.test(err.message));
    });

    it('refuses to call an unconfigured API', async () => {
        const node = api.apiBaseUrl();
        const read = api.readApiBaseUrl();
        api.configureApi('');
        await assert.rejects(api.submitTransaction(SUBMISSION), (err: unknown) => err instanceof api.ApiError && /node API address is required/.test(err.message));
        api.configureApi(node);
        api.configureReadApi('');
        await assert.rejects(api.fetchStatus(), (err: unknown) => err instanceof api.ApiError && /read API address is required/.test(err.message));
        api.configureReadApi(read);
    });
});

describe('Node address and read address', () => {
    let node: Server;
    let read: Server;
    let nodeUrl = '';
    let readUrl = '';
    const nodeHits: string[] = [];
    const readHits: string[] = [];

    async function listen(hits: string[]): Promise<{ server: Server; url: string }> {
        const server = createServer((req, res) => handle(req, res, hits));
        await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
        const address = server.address();
        if (!address || typeof address === 'string') throw new Error('server has no port');
        return { server, url: `http://127.0.0.1:${address.port}` };
    }

    /** Every call the wallet makes, in the shape the routing is checked against. */
    async function everyCall(): Promise<void> {
        await api.fetchStatus();
        await api.fetchAccount(ACCOUNT);
        await api.fetchTransactions(ACCOUNT, 2);
        await api.fetchContract(CONTRACT);
        await api.submitTransaction(SUBMISSION);
    }

    function clearHits(): void {
        nodeHits.length = 0;
        readHits.length = 0;
    }

    before(async () => {
        ({ server: node, url: nodeUrl } = await listen(nodeHits));
        ({ server: read, url: readUrl } = await listen(readHits));
    });

    after(async () => {
        api.configureReadApi('');
        await new Promise<void>(resolve => node.close(() => resolve()));
        await new Promise<void>(resolve => read.close(() => resolve()));
    });

    it('refuses a read while no read address is configured', async () => {
        api.configureApi(nodeUrl);
        api.configureReadApi('');
        assert.equal(api.readApiBaseUrl(), '');
        clearHits();
        await assert.rejects(api.fetchStatus(), (err: unknown) => err instanceof api.ApiError && /read API address is required/.test(err.message));
        await api.submitTransaction(SUBMISSION);
        assert.deepEqual(nodeHits, ['POST /api/v1/transactions']);
        assert.deepEqual(readHits, []);
    });

    it('sends every read to the read address and the submission to the node address', async () => {
        api.configureApi(nodeUrl);
        api.configureReadApi(`${readUrl}/`);
        assert.equal(api.apiBaseUrl(), nodeUrl);
        assert.equal(api.readApiBaseUrl(), readUrl);
        clearHits();
        await everyCall();
        assert.deepEqual(readHits, [
            'GET /api/v1/status',
            `GET /api/v1/accounts/${ACCOUNT}`,
            `GET /api/v1/accounts/${ACCOUNT}/transactions?limit=2`,
            `GET /api/v1/contracts/${CONTRACT}`
        ]);
        assert.deepEqual(nodeHits, [
            'POST /api/v1/transactions'
        ]);
    });

    it('names the address that failed in the error message', async () => {
        const closed = await listen([]);
        await new Promise<void>(resolve => closed.server.close(() => resolve()));
        api.configureApi(nodeUrl);
        api.configureReadApi(closed.url);
        await assert.rejects(api.fetchStatus(), (err: unknown) => err instanceof api.ApiError && err.message.startsWith(`The read API at ${closed.url} did not answer`));
        await api.submitTransaction(SUBMISSION);
        api.configureApi(closed.url);
        api.configureReadApi(readUrl);
        await assert.rejects(api.submitTransaction(SUBMISSION), (err: unknown) => err instanceof api.ApiError && err.message.startsWith(`The node API at ${closed.url} did not answer`));
        await assert.rejects(api.fetchAccount('bad'), (err: unknown) => err instanceof api.ApiError && err.message.startsWith(`The read API at ${readUrl}: `) && /"balance"/.test(err.message));
    });
});

describe('Market reads from the read mirror', () => {
    let mirror: Server;
    let mirrorUrl = '';
    let hasTrade = true;
    const SALE = 'ab'.repeat(32);
    const PRICE = { currency: 'USD', price: '0.5', trades: 2, updated: '2026-11-02T10:00:00.000Z', amount: '100', expectedSats: 150000, satsPerSbrit: '1500', saleId: SALE, tradeHeight: 40, height: 42 };
    const TRADE = { saleId: SALE, cid: CONTRACT, seller: ACCOUNT, buyer: ACCOUNT, amount: '100', expectedSats: 150000, satsPerSbrit: '1500', usdPriceOfSbrit: '0.5', closedAt: 1762077600000, height: 40 };
    const MINT = { totalMinted: '1400', maxSupply: '10000000', lastMintTime: '2026-11-27T12:21:26.900Z', nextMintTime: '2026-11-27T12:23:26.000Z', intervalMilliSeconds: 120000, height: 42 };
    let mintAnswer: Record<string, unknown> = MINT;
    const hits: string[] = [];

    before(async () => {
        mirror = createServer((req, res) => {
            hits.push(`${req.method} ${req.url}`);
            const reply = (status: number, body: unknown): void => {
                res.writeHead(status, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(body));
            };
            const url = req.url || '';
            if (url === '/api/v1/market/price') {
                return hasTrade ? reply(200, PRICE) : reply(404, { error: 'ERR_KEY_NOT_FOUND', message: 'No completed trade at height 42', details: { height: 42 } });
            }
            if (url === '/api/v1/mint') return reply(200, mintAnswer);
            if (url === '/api/v1/market/trades?limit=1') return reply(200, { trades: [TRADE], next: `40:${SALE}`, height: 42 });
            if (url === `/api/v1/market/trades?limit=1&before=40%3A${SALE}`) return reply(200, { trades: [], next: null, height: 42 });
            reply(404, { error: 'ERR_KEY_NOT_FOUND', message: `Route GET ${url} not found` });
        });
        await new Promise<void>(resolve => mirror.listen(0, '127.0.0.1', resolve));
        const address = mirror.address();
        if (!address || typeof address === 'string') throw new Error('server has no port');
        mirrorUrl = `http://127.0.0.1:${address.port}`;
    });

    after(async () => {
        api.configureReadApi('');
        await new Promise<void>(resolve => mirror.close(() => resolve()));
    });

    it('reads the latest trade as the price', async () => {
        api.configureReadApi(mirrorUrl);
        hasTrade = true;
        assert.deepEqual(await api.fetchPrice(), PRICE);
    });

    it('answers null while no trade exists, and throws on a 404 of an unknown route', async () => {
        api.configureReadApi(mirrorUrl);
        hasTrade = false;
        assert.equal(await api.fetchPrice(), null);
        hasTrade = true;
        api.configureReadApi(`${mirrorUrl}/elsewhere`);
        await assert.rejects(api.fetchPrice(), (err: unknown) => err instanceof api.ApiError && err.status === 404);
    });

    it('pages the trades with next and before', async () => {
        api.configureReadApi(mirrorUrl);
        const first = await api.fetchTrades(1);
        assert.deepEqual(first, { trades: [TRADE], next: `40:${SALE}`, height: 42 });
        const second = await api.fetchTrades(1, first.next ?? undefined);
        assert.deepEqual(second, { trades: [], next: null, height: 42 });
    });

    it('reads the mint info with its two date-times, with null for what the chain does not have yet, leaves out a field it does not know, and refuses an answer without a required field or with a time that is a number', async () => {
        api.configureReadApi(mirrorUrl);
        mintAnswer = MINT;
        assert.deepEqual(await api.fetchMintInfo(), MINT);
        const unminted = { totalMinted: '0', maxSupply: '10000000', lastMintTime: null, nextMintTime: null, intervalMilliSeconds: null, height: 3 };
        mintAnswer = unminted;
        assert.deepEqual(await api.fetchMintInfo(), unminted);
        mintAnswer = { ...MINT, totalMinted: undefined };
        await assert.rejects(api.fetchMintInfo(), (err: unknown) => err instanceof api.ApiError && /"totalMinted"/.test(err.message));
        mintAnswer = { ...MINT, lastSlot: 7 };
        assert.deepEqual(await api.fetchMintInfo(), MINT);
        mintAnswer = { ...MINT, nextMintTime: 1795779806000 };
        await assert.rejects(api.fetchMintInfo(), (err: unknown) => err instanceof api.ApiError && /"nextMintTime"/.test(err.message));
        mintAnswer = MINT;
    });

    it('refuses the market reads while no read address is configured', async () => {
        api.configureReadApi('');
        hits.length = 0;
        await assert.rejects(api.fetchPrice(), (err: unknown) => err instanceof api.ApiError && /read API address/.test(err.message));
        await assert.rejects(api.fetchTrades(), (err: unknown) => err instanceof api.ApiError && /read API address/.test(err.message));
        await assert.rejects(api.fetchMintInfo(), (err: unknown) => err instanceof api.ApiError && /read API address/.test(err.message));
        assert.deepEqual(hits, []);
    });
});

describe('Transaction lookup from the read mirror', () => {
    let mirror: Server;
    let node: Server;
    let mirrorUrl = '';
    let nodeUrl = '';
    const FOUND = 'a'.repeat(64);
    const CALL = 'b'.repeat(64);
    const UNKNOWN = '0'.repeat(64);
    const RECORD = { txid: FOUND, type: 'transfer', from: ACCOUNT, to: CONTRACT, amount: '1.5', asset: 'SBRIT', timestamp: 1762077600000, blockCount: 40, position: 0 };
    const mirrorHits: string[] = [];
    const nodeHits: string[] = [];

    async function listen(server: Server): Promise<string> {
        await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
        const address = server.address();
        if (!address || typeof address === 'string') throw new Error('server has no port');
        return `http://127.0.0.1:${address.port}`;
    }

    before(async () => {
        mirror = createServer((req, res) => {
            mirrorHits.push(`${req.method} ${req.url}`);
            const reply = (status: number, body: unknown): void => {
                res.writeHead(status, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(body));
            };
            const url = req.url || '';
            if (url === `/api/v1/transactions/${FOUND}`) return reply(200, RECORD);
            if (url === '/api/v1/transactions/paid') return reply(200, { ...RECORD, txid: 'paid', amount: '0.1', fee: { amount: '0.01', asset: 'SBRIT' } });
            if (url === '/api/v1/transactions/mint') return reply(200, { ...RECORD, txid: 'mint', type: 'mint', from: '', fee: null });
            if (url === '/api/v1/transactions/badfee') return reply(200, { ...RECORD, txid: 'badfee', fee: { asset: 'SBRIT' } });
            if (url === `/api/v1/transactions/${CALL}`) return reply(200, { ...RECORD, txid: CALL, type: 'contract_call', amount: '0', method: 'register' });
            if (url === `/api/v1/transactions/${UNKNOWN}`) return reply(404, { error: 'ERR_KEY_NOT_FOUND', message: `Transaction ${UNKNOWN} not found at height 42`, details: { txid: UNKNOWN, height: 42 } });
            if (url === '/api/v1/transactions/short') return reply(400, { error: 'ERR_INVALID_TRANSACTION', message: 'Invalid transaction id: short', details: { field: 'txid' } });
            if (url === '/api/v1/transactions/partial') return reply(200, { txid: 'partial', type: 'transfer', from: ACCOUNT, to: CONTRACT, amount: '1', timestamp: 5 });
            reply(404, { error: 'ERR_KEY_NOT_FOUND', message: `Route GET ${url} not found` });
        });
        node = createServer((req, res) => {
            nodeHits.push(`${req.method} ${req.url}`);
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'ERR_INTERNAL', message: 'the node must not be asked' }));
        });
        mirrorUrl = await listen(mirror);
        nodeUrl = await listen(node);
        api.configureApi(nodeUrl);
    });

    after(async () => {
        api.configureReadApi('');
        await new Promise<void>(resolve => mirror.close(() => resolve()));
        await new Promise<void>(resolve => node.close(() => resolve()));
    });

    it('reads a transaction with its asset and block height, and the method of a contract call', async () => {
        api.configureReadApi(mirrorUrl);
        const found = await api.fetchTransaction(FOUND);
        assert.equal(found?.txid, FOUND);
        assert.equal(found?.amount, '1.5');
        assert.equal(found?.asset, 'SBRIT');
        assert.equal(found?.blockCount, 40);
        assert.equal(found?.method, undefined);
        const call = await api.fetchTransaction(CALL);
        assert.equal(call?.method, 'register');
    });

    it('reads the fee the transaction paid, and none for a transaction that paid none', async () => {
        api.configureReadApi(mirrorUrl);
        const paid = await api.fetchTransaction('paid');
        assert.equal(paid?.amount, '0.1');
        assert.deepEqual(paid?.fee, { amount: '0.01', asset: 'SBRIT' });
        assert.equal((await api.fetchTransaction('mint'))?.fee, undefined);
        // a mirror that sends no fee at all: the field is absent, nothing fails
        assert.equal((await api.fetchTransaction(FOUND))?.fee, undefined);
        // a fee that cannot be read is refused, never shown as no fee
        await assert.rejects(api.fetchTransaction('badfee'), (err: unknown) => err instanceof api.ApiError && /transaction fee has no "amount" field/.test(err.message));
    });

    it('answers null while the mirror does not have the transaction, and throws on a malformed id, an unknown route and a record without its block', async () => {
        api.configureReadApi(mirrorUrl);
        assert.equal(await api.fetchTransaction(UNKNOWN), null);
        await assert.rejects(api.fetchTransaction('short'), (err: unknown) => err instanceof api.ApiError && err.status === 400 && err.code === 'ERR_INVALID_TRANSACTION');
        await assert.rejects(api.fetchTransaction('partial'), (err: unknown) => err instanceof api.ApiError && /"asset"/.test(err.message));
        api.configureReadApi(`${mirrorUrl}/elsewhere`);
        await assert.rejects(api.fetchTransaction(FOUND), (err: unknown) => err instanceof api.ApiError && err.status === 404);
    });

    it('never asks the node: with a read address the mirror answers, without one the lookup is refused', async () => {
        api.configureReadApi(mirrorUrl);
        mirrorHits.length = 0;
        nodeHits.length = 0;
        await api.fetchTransaction(FOUND);
        assert.deepEqual(mirrorHits, [`GET /api/v1/transactions/${FOUND}`]);
        api.configureReadApi('');
        await assert.rejects(api.fetchTransaction(FOUND), (err: unknown) => err instanceof api.ApiError && /read API address/.test(err.message));
        assert.deepEqual(nodeHits, []);
    });
});

describe('Public keys and signatures from the read mirror', () => {
    let mirror: Server;
    let node: Server;
    let mirrorUrl = '';
    const mirrorHits: string[] = [];
    const nodeHits: string[] = [];
    /** What the mirror answers, by path; any other path is the mirror's unknown route */
    let answers: Record<string, { status: number; body: unknown }> = {};

    // Two signers of the scheme protocol version 1 accepts, and a contract call both signed: the mirror's answer for it is built from the submission
    const first = createKeyPair(SCHEME_ED25519_MLDSA65);
    const second = createKeyPair(SCHEME_ED25519_MLDSA65);
    const sender = createUserAddress(first);
    const callOf = (amount: string) => buildContractCallTx({ from: sender, to: CONTRACT, method: 'approve', data: { id: 1 }, codeHash: 'ab', sandboxHash: 'cd', amount, sequence: 1, timestamp: 1762077600000, salt: '00'.repeat(16) });
    const UNKNOWN = '0'.repeat(64);

    type Signer = { address: string; publicKey: SignerPublicKey; signatureHash: string; signature: string[] };
    type Answer = { txid: string; blockCount: number; position: number; transaction: Record<string, unknown>; signers: Signer[] };

    /** The answer of the mirror's signatures route for a submission: the transaction as it is carried, and its signers in the order of its signature list */
    function answerOf(submission: TransactionSubmission): Answer {
        const tx = submission.transaction;
        const signers = tx.signature.map(envelope => ({ address: envelope.publickey[0], publicKey: submission.detached.publicKeys[envelope.publickey[0]], signatureHash: envelope.signature[0], signature: submission.detached.signatures[envelope.signature[0]] }));
        return { txid: computeTxId(tx), blockCount: 40, position: 2, transaction: tx as unknown as Record<string, unknown>, signers };
    }

    let answer: Answer;
    const keyPath = (address: string): string => `/api/v1/accounts/${address}/publickey`;
    const signaturePath = (hash: string): string => `/api/v1/signatures/${hash}`;
    const signersPath = (txid: string): string => `/api/v1/transactions/${txid}/signatures`;
    const refusedWith = (text: RegExp) => (err: unknown): boolean => err instanceof api.ApiError && err.code === '' && text.test(err.message);

    async function listen(server: Server): Promise<string> {
        await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
        const address = server.address();
        if (!address || typeof address === 'string') throw new Error('server has no port');
        return `http://127.0.0.1:${address.port}`;
    }

    before(async () => {
        answer = answerOf(await signTransaction(callOf('0'), [first, second]));
        mirror = createServer((req, res) => {
            mirrorHits.push(`${req.method} ${req.url}`);
            const found = answers[req.url || ''] ?? { status: 404, body: { error: 'ERR_KEY_NOT_FOUND', message: `Route GET ${req.url} not found` } };
            res.writeHead(found.status, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(found.body));
        });
        node = createServer((req, res) => {
            nodeHits.push(`${req.method} ${req.url}`);
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'ERR_INTERNAL', message: 'the node must not be asked' }));
        });
        mirrorUrl = await listen(mirror);
        api.configureApi(await listen(node));
    });

    after(async () => {
        api.configureReadApi('');
        await new Promise<void>(resolve => mirror.close(() => resolve()));
        await new Promise<void>(resolve => node.close(() => resolve()));
    });

    it('reads the public key of an address, null while the mirror does not have it, and refuses a key that does not give the address', async () => {
        api.configureReadApi(mirrorUrl);
        const { address, publicKey } = answer.signers[0];
        const other = answer.signers[1];
        answers = { [keyPath(address)]: { status: 200, body: { address, publicKey, blockCount: 7 } } };
        mirrorHits.length = 0;
        assert.deepEqual(await api.fetchPublicKey(address), { address, publicKey, blockCount: 7 });
        assert.deepEqual(mirrorHits, [`GET ${keyPath(address)}`]);
        // the mirror does not have the key: its 404 with the height it is at
        answers = { [keyPath(address)]: { status: 404, body: { error: 'ERR_KEY_NOT_FOUND', message: `Public key of ${address} not found at height 42`, details: { address, height: 42 } } } };
        assert.equal(await api.fetchPublicKey(address), null);
        // an unknown route and an invalid address are failures, not an absent key
        answers = {};
        await assert.rejects(api.fetchPublicKey(address), (err: unknown) => err instanceof api.ApiError && err.status === 404);
        answers = { [keyPath('bad')]: { status: 400, body: { error: 'ERR_INVALID_ADDRESS', message: 'Invalid address: bad', details: { field: 'address' } } } };
        await assert.rejects(api.fetchPublicKey('bad'), (err: unknown) => err instanceof api.ApiError && err.status === 400 && err.code === 'ERR_INVALID_ADDRESS');
        // what the mirror answers is checked: the address asked, a key itself, and a key that gives the address
        const refused = async (body: unknown, text: RegExp): Promise<void> => {
            answers = { [keyPath(address)]: { status: 200, body } };
            await assert.rejects(api.fetchPublicKey(address), refusedWith(text), String(text));
        };
        await refused({ address: other.address, publicKey: other.publicKey, blockCount: 7 }, /was asked/);
        await refused({ address, publicKey: other.publicKey, blockCount: 7 }, /does not give the address/);
        await refused({ address, publicKey: { ...publicKey, keysource: 'location', publickey: [address] }, blockCount: 7 }, /not a well-formed key/);
        await refused({ address, publicKey: { ...publicKey, scheme: SCHEME_ED25519 }, blockCount: 7 }, /not a well-formed key/);
        await refused({ address, blockCount: 7 }, /no "publicKey" object/);
        await refused({ address, publicKey }, /"blockCount"/);
        assert.match(await api.fetchPublicKey(address).then(() => '', (err: Error) => err.message), /^The read API at http/);
    });

    it('reads the signatures of a signature hash, null while the mirror does not have them, and refuses a list that does not give the hash', async () => {
        api.configureReadApi(mirrorUrl);
        const { signatureHash: hash, signature } = answer.signers[0];
        answers = { [signaturePath(hash)]: { status: 200, body: { hash, signature, blockCount: 9 } } };
        mirrorHits.length = 0;
        assert.deepEqual(await api.fetchSignature(hash), { hash, signature, blockCount: 9 });
        assert.deepEqual(mirrorHits, [`GET ${signaturePath(hash)}`]);
        answers = { [signaturePath(hash)]: { status: 404, body: { error: 'ERR_KEY_NOT_FOUND', message: 'not found at height 42', details: { hash, height: 42 } } } };
        assert.equal(await api.fetchSignature(hash), null);
        answers = {};
        await assert.rejects(api.fetchSignature(hash), (err: unknown) => err instanceof api.ApiError && err.status === 404);
        answers = { [signaturePath('short')]: { status: 400, body: { error: 'ERR_INVALID_JSON', message: 'Invalid signature hash: short', details: { field: 'hash' } } } };
        await assert.rejects(api.fetchSignature('short'), (err: unknown) => err instanceof api.ApiError && err.status === 400 && err.code === 'ERR_INVALID_JSON');
        const refused = async (body: unknown, text: RegExp): Promise<void> => {
            answers = { [signaturePath(hash)]: { status: 200, body } };
            await assert.rejects(api.fetchSignature(hash), refusedWith(text), String(text));
        };
        await refused({ hash: answer.signers[1].signatureHash, signature: answer.signers[1].signature, blockCount: 9 }, /was asked/);
        await refused({ hash, signature: answer.signers[1].signature, blockCount: 9 }, /do not give the signature hash/);
        await refused({ hash, signature: [...signature].reverse(), blockCount: 9 }, /do not give the signature hash/);
        await refused({ hash, blockCount: 9 }, /no "signature" list/);
        await refused({ hash, signature }, /"blockCount"/);
    });

    it('reads a transaction with its signers in one request, and null while the mirror does not have it', async () => {
        api.configureReadApi(mirrorUrl);
        assert.equal(answer.signers.length, 2);
        answers = { [signersPath(answer.txid)]: { status: 200, body: answer } };
        mirrorHits.length = 0;
        nodeHits.length = 0;
        assert.deepEqual(await api.fetchTransactionSignatures(answer.txid), JSON.parse(JSON.stringify(answer)));
        assert.deepEqual(mirrorHits, [`GET ${signersPath(answer.txid)}`]);
        answers = { [signersPath(UNKNOWN)]: { status: 404, body: { error: 'ERR_KEY_NOT_FOUND', message: `Transaction ${UNKNOWN} not found at height 42`, details: { txid: UNKNOWN, height: 42 } } } };
        assert.equal(await api.fetchTransactionSignatures(UNKNOWN), null);
        answers = {};
        await assert.rejects(api.fetchTransactionSignatures(answer.txid), (err: unknown) => err instanceof api.ApiError && err.status === 404);
        answers = { [signersPath('short')]: { status: 400, body: { error: 'ERR_INVALID_TRANSACTION', message: 'Invalid transaction id: short', details: { field: 'txid' } } } };
        await assert.rejects(api.fetchTransactionSignatures('short'), (err: unknown) => err instanceof api.ApiError && err.status === 400 && err.code === 'ERR_INVALID_TRANSACTION');
        assert.deepEqual(nodeHits, []);
    });

    it('refuses an answer whose transaction, signers, keys or signatures are not those of the transaction id asked', async () => {
        api.configureReadApi(mirrorUrl);
        const [a, b] = answer.signers;
        const refused = async (body: unknown, text: RegExp): Promise<void> => {
            answers = { [signersPath(answer.txid)]: { status: 200, body } };
            await assert.rejects(api.fetchTransactionSignatures(answer.txid), refusedWith(text), String(text));
        };
        await refused({ ...answer, txid: UNKNOWN }, /was asked/);
        await refused({ ...answer, transaction: undefined }, /no "transaction" object/);
        await refused({ ...answer, signers: undefined }, /no "signers" list/);
        // a transaction that is not the one of the id: a changed field, and a changed envelope
        await refused({ ...answer, transaction: { ...answer.transaction, amount: '5' } }, /whose id is [0-9a-f]{64}, not/);
        await refused({ ...answer, transaction: { ...answer.transaction, signature: [(answer.transaction.signature as unknown[])[0]] }, signers: [a] }, /whose id is [0-9a-f]{64}, not/);
        // the signers are those of the signature list: one per envelope, in its order
        await refused({ ...answer, signers: [a] }, /holds 1 signers for the 2 signatures/);
        await refused({ ...answer, signers: [a, b, b] }, /holds 3 signers for the 2 signatures/);
        await refused({ ...answer, signers: [b, a] }, /signer 0 that is not the signer of signature 0/);
        await refused({ ...answer, signers: [a, 'junk'] }, /signer that is not an object/);
        await refused({ ...answer, signers: [a, { ...b, signatureHash: a.signatureHash }] }, /signer 1 that is not the signer of signature 1/);
        // every key gives its address and every list its hash
        await refused({ ...answer, signers: [{ ...a, publicKey: b.publicKey }, b] }, /does not give the address/);
        await refused({ ...answer, signers: [a, { ...b, signature: a.signature }] }, /do not give the signature hash/);
        await refused({ ...answer, signers: [a, { ...b, publicKey: undefined }] }, /no "publicKey" object/);
        await refused({ ...answer, blockCount: undefined }, /"blockCount"/);
        await refused({ ...answer, position: undefined }, /"position"/);
    });

    it('refuses a transaction whose signatures do not verify, although its id, keys and hashes fit', async () => {
        api.configureReadApi(mirrorUrl);
        // the signatures of another transaction, put into this one: every hash and the id fit, no signature verifies
        const forged = answerOf(combineTxWithSigs(callOf('0'), await getTxSignatures(callOf('7'), [first, second])));
        answers = { [signersPath(forged.txid)]: { status: 200, body: forged } };
        await assert.rejects(api.fetchTransactionSignatures(forged.txid), refusedWith(/does not verify: Signature 0: Invalid signature/));
        // a transaction without a signature
        const unsigned = { ...answerOf({ transaction: callOf('0'), detached: { publicKeys: {}, signatures: {} } }) };
        answers = { [signersPath(unsigned.txid)]: { status: 200, body: unsigned } };
        await assert.rejects(api.fetchTransactionSignatures(unsigned.txid), refusedWith(/does not verify: Signature array cannot be empty/));
    });

    it('never asks the node: without a read address the three reads are refused', async () => {
        api.configureReadApi('');
        mirrorHits.length = 0;
        nodeHits.length = 0;
        await assert.rejects(api.fetchPublicKey(sender), (err: unknown) => err instanceof api.ApiError && /read API address/.test(err.message));
        await assert.rejects(api.fetchSignature(answer.signers[0].signatureHash), (err: unknown) => err instanceof api.ApiError && /read API address/.test(err.message));
        await assert.rejects(api.fetchTransactionSignatures(answer.txid), (err: unknown) => err instanceof api.ApiError && /read API address/.test(err.message));
        assert.deepEqual(mirrorHits, []);
        assert.deepEqual(nodeHits, []);
    });
});

describe('Faucet request', () => {
    const TXID = 'c'.repeat(64);
    let node: Server;
    let read: Server;
    let nodeUrl = '';
    let readUrl = '';
    /** The chain id the read server reports */
    let readChainId: number = CHAIN_ID.DEVNET_1;
    /** How the node server answers the faucet route */
    let nodeAnswer: 'included' | 'pending' | 'forbidden' | 'held' | 'partial' = 'included';
    const nodeHits: string[] = [];
    const readHits: string[] = [];
    let nodeBody = '';

    /** Answers like a read mirror: the status with the chain id of the test */
    function handleRead(req: IncomingMessage, res: ServerResponse): void {
        readHits.push(`${req.method} ${req.url}`);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ chainId: readChainId, version: 1, network: 'devnet', height: 42, tip: 'ab'.repeat(32) }));
    }

    /** Answers like the Accountable Node's faucet route, in the way the test chose */
    function handleNode(req: IncomingMessage, res: ServerResponse): void {
        nodeHits.push(`${req.method} ${req.url}`);
        let data = '';
        req.on('data', chunk => { data += chunk; });
        req.on('end', () => {
            nodeBody = data;
            const reply = (status: number, body: unknown): void => {
                res.writeHead(status, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(body));
            };
            if (req.url !== '/api/v1/faucet' || req.method !== 'POST') return reply(404, { error: 'not found' });
            if (nodeAnswer === 'pending') return reply(202, { txid: TXID, status: 'pending', amount: '0.5' });
            if (nodeAnswer === 'forbidden') return reply(403, { error: 'ERR_FORBIDDEN', message: 'The faucet is not available on mainnet', details: { network: 'mainnet' } });
            if (nodeAnswer === 'held') return reply(400, { error: 'ERR_INVALID_TRANSACTION', message: `Address ${ACCOUNT} already holds 0.5 SBRIT or more`, details: { field: 'address', limit: '0.5' } });
            if (nodeAnswer === 'partial') return reply(200, { status: 'included', amount: '0.5' });
            reply(200, { txid: TXID, status: 'included', amount: '0.5' });
        });
    }

    async function listen(handler: (req: IncomingMessage, res: ServerResponse) => void): Promise<{ server: Server; url: string }> {
        const server = createServer(handler);
        await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
        const address = server.address();
        if (!address || typeof address === 'string') throw new Error('server has no port');
        return { server, url: `http://127.0.0.1:${address.port}` };
    }

    /** Both addresses configured, the program registered for the given network, the node answer, and empty request records */
    function arrange(name: NetworkName, answer: typeof nodeAnswer = 'included'): void {
        api.configureApi(nodeUrl);
        api.configureReadApi(readUrl);
        configureNetwork(name);
        readChainId = CHAIN_ID.DEVNET_1;
        nodeAnswer = answer;
        nodeHits.length = 0;
        readHits.length = 0;
        nodeBody = '';
    }

    before(async () => {
        ({ server: node, url: nodeUrl } = await listen(handleNode));
        ({ server: read, url: readUrl } = await listen(handleRead));
    });

    after(async () => {
        api.configureReadApi('');
        configureNetwork('devnet');
        await new Promise<void>(resolve => node.close(() => resolve()));
        await new Promise<void>(resolve => read.close(() => resolve()));
    });

    for (const name of ['devnet', 'testnet'] as const) {
        it(`on ${name}, the registered network, sends the address to the node and asks the read address nothing`, async () => {
            arrange(name);
            assert.deepEqual(await api.requestFaucet(ACCOUNT), { txid: TXID, status: 'included', amount: '0.5' });
            assert.deepEqual(readHits, []);
            assert.deepEqual(nodeHits, ['POST /api/v1/faucet']);
            assert.equal(nodeBody, `{"address":"${ACCOUNT}"}`);
        });
    }

    it('on mainnet refuses and sends nothing to the node', async () => {
        arrange('mainnet');
        await assert.rejects(api.requestFaucet(ACCOUNT), (err: unknown) => err instanceof api.ApiError && err.status === 0 && err.code === '' && /not available on mainnet/.test(err.message));
        assert.deepEqual(readHits, []);
        assert.deepEqual(nodeHits, []);
    });

    it('lists devnet and testnet, and nothing else, as the faucet networks', () => {
        assert.deepEqual([...api.FAUCET_NETWORKS], ['devnet', 'testnet']);
    });

    it('the network is the registered one, not what a read mirror reports: no read address is needed', async () => {
        arrange('devnet');
        api.configureReadApi('');
        assert.deepEqual(await api.requestFaucet(ACCOUNT), { txid: TXID, status: 'included', amount: '0.5' });
        assert.deepEqual(nodeHits, ['POST /api/v1/faucet']);
    });

    it('fetchStatus refuses a read mirror of another chain, and reads the mirror of the registered chain', async () => {
        arrange('devnet');
        assert.equal((await api.fetchStatus()).chainId, CHAIN_ID.DEVNET_1);
        // the mirror serves the second chain of devnet, the program is registered for the first
        readChainId = CHAIN_ID.DEVNET_2;
        await assert.rejects(api.fetchStatus(), (err: unknown) => err instanceof api.ApiError && err.message === `The read API at ${readUrl}: it serves chain id ${CHAIN_ID.DEVNET_2}; this program is registered for chain id ${CHAIN_ID.DEVNET_1} (devnet). Nothing of that chain is read.`);
        // registered for that chain, the same mirror is read
        configureNetwork('devnet', CHAIN_ID.DEVNET_2);
        assert.deepEqual(await api.fetchStatus(), { chainId: CHAIN_ID.DEVNET_2, version: 1, network: 'devnet', height: 42, tip: 'ab'.repeat(32) });
        // a mirror of another network
        readChainId = CHAIN_ID.MAINNET;
        await assert.rejects(api.fetchStatus(), (err: unknown) => err instanceof api.ApiError && /serves chain id 1; this program is registered for chain id 5 \(devnet\)/.test(err.message));
        configureNetwork('devnet');
    });

    it('returns a grant the node is still processing as pending', async () => {
        arrange('testnet', 'pending');
        assert.deepEqual(await api.requestFaucet(ACCOUNT), { txid: TXID, status: 'pending', amount: '0.5' });
    });

    it('throws the refusals of the node as ApiError with its code, status and details', async () => {
        // The program is registered for a test network while the node address is a mainnet node: the node is the judge
        arrange('testnet', 'forbidden');
        await assert.rejects(api.requestFaucet(ACCOUNT), (err: unknown) => err instanceof api.ApiError && err.status === 403 && err.code === 'ERR_FORBIDDEN' && /not available on mainnet/.test(err.message));
        assert.deepEqual(nodeHits, ['POST /api/v1/faucet']);
        arrange('devnet', 'held');
        await assert.rejects(api.requestFaucet(ACCOUNT), (err: unknown) => err instanceof api.ApiError && err.status === 400 && err.code === 'ERR_INVALID_TRANSACTION' && (err.details as { limit?: string }).limit === '0.5');
    });

    it('reports an answer without a txid, naming the node address', async () => {
        arrange('devnet', 'partial');
        await assert.rejects(api.requestFaucet(ACCOUNT), (err: unknown) => err instanceof api.ApiError && err.message.startsWith(`The node API at ${nodeUrl}: `) && /"txid"/.test(err.message));
    });
});

describe('Multisig requests of the node', () => {
    // Two schemes, so the readers are shown to take a key and a signature of any number of entries
    const SIGNER: SignerPublicKey = { keysource: 'key', publickey: ['AOOY5DUYC2ULO2AYWDX3MNKXO6C4AJV6LU5UNYMCIGJQVOO5EE3M2'], scheme: 'secp256k1' };
    // The public key string of SIGNER, as tests/wallet-vectors.json has it for the same key, written outside the SDK
    const SIGNER_STRING = 'PAAQS43FMNYDENJWNMYQAIIDTWHI5GAWVC3WQGFQ563DKV3XQXACNPS5HNDODASBSMFLTXJBG3G6LR7EFU';
    const HYBRID_SIGNER: SignerPublicKey = { keysource: 'key', publickey: ['AOOY5DUYC2ULO2AYWDX3MNKXO6C4AJV6LU5UNYMCIGJQVOO5EE3M2', 'ZXG43TON'.repeat(390)], scheme: 'secp256k1+ml-dsa-65' };
    const ENVELOPE: SignatureEnvelope = { ...SIGNER, signature: ['GBCAEIDZNFVY7DYU5LC3YFIR2U2JV63HJRILWWLY466EODVYHLLZFQEDX4BCAUK23XAPUZWKH2HM2JCLZAPVRTPNM3FOOOK5CK4CPKJ7BQ7EEIN4'], signaturesource: 'signature' };
    const HYBRID_ENVELOPE: SignatureEnvelope = { ...HYBRID_SIGNER, signature: [ENVELOPE.signature[0], 'ZXG43TON'.repeat(661)], signaturesource: 'signature' };
    const RECORD = {
        id: 'e'.repeat(64),
        unsignedTx: { type: 'contract_call', from: ACCOUNT, to: CONTRACT, method: 'addKey', data: '7b7d', sequence: 4, timestamp: 1760000000000 },
        contract: CONTRACT,
        method: 'addKey',
        thresholdM: 2,
        authorizedSigners: [SIGNER, HYBRID_SIGNER],
        signatures: [{ ...ENVELOPE, receivedAt: 1760000000500 }, { ...HYBRID_ENVELOPE, receivedAt: 1760000000600 }],
        status: 'pending',
        createdAt: 1760000000100,
        expiresAt: 1760003600000
    };
    /** The id the node server does not know */
    const UNKNOWN_ID = '0'.repeat(64);
    let node: Server;
    /** The record the node server answers with */
    let answer: unknown = RECORD;
    /** The submission the node server adds to the answer of the create, signature and submit routes; none when undefined */
    let submission: unknown = undefined;
    const hits: string[] = [];
    /** The bodies the node server received, in the order of hits */
    const bodies: string[] = [];

    before(async () => {
        node = createServer((req, res) => {
            hits.push(`${req.method} ${req.url}`);
            let data = '';
            req.on('data', chunk => { data += chunk; });
            req.on('end', () => {
                bodies.push(data);
                const route = (req.url || '').split('?')[0];
                const send = (status: number, body: unknown): void => {
                    res.writeHead(status, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify(body));
                };
                if (req.method === 'GET' && route === '/api/v1/multisig') return send(200, { records: [answer] });
                if (req.method === 'GET' && route === `/api/v1/multisig/${UNKNOWN_ID}`) return send(404, { error: 'ERR_KEY_NOT_FOUND', message: 'Unknown multisig request' });
                if (req.method === 'GET') return send(200, { record: answer });
                send(200, submission === undefined ? { record: answer } : { record: answer, submission });
            });
        });
        await new Promise<void>(resolve => node.listen(0, '127.0.0.1', resolve));
        const address = node.address();
        if (!address || typeof address === 'string') throw new Error('server has no port');
        api.configureApi(`http://127.0.0.1:${address.port}`);
    });

    after(async () => {
        await new Promise<void>(resolve => node.close(() => resolve()));
    });

    it('writes the public key as one signer value, its public key string, and reads the records in the envelope forms', async () => {
        answer = RECORD;
        hits.length = 0;
        const records = await api.fetchMultisigRequests(SIGNER, 'pending');
        assert.equal(hits.length, 1);
        const url = new URL(hits[0].replace(/^GET /, ''), 'http://node');
        assert.equal(url.pathname, '/api/v1/multisig');
        assert.deepEqual(url.searchParams.getAll('signer'), [SIGNER_STRING], 'one value, the public key string');
        assert.ok(hits[0].includes(`signer=${SIGNER_STRING}`), 'the string needs no escaping in a web address');
        assert.equal(url.searchParams.get('status'), 'pending');
        assert.equal(records.length, 1);
        assert.deepEqual(records[0].authorizedSigners, [SIGNER, HYBRID_SIGNER]);
        assert.deepEqual(records[0].signatures, [{ ...ENVELOPE, receivedAt: 1760000000500 }, { ...HYBRID_ENVELOPE, receivedAt: 1760000000600 }]);

        hits.length = 0;
        await api.fetchMultisigRequests(SIGNER);
        assert.deepEqual(new URL(hits[0].replace(/^GET /, ''), 'http://node').searchParams.getAll('signer'), [SIGNER_STRING]);
        assert.ok(!hits[0].includes('status='));

        // a key that cannot be written as a public key string is refused before anything is sent
        hits.length = 0;
        assert.throws(() => api.fetchMultisigRequests({ ...SIGNER, keysource: 'location' }), /not resolved/);
        assert.throws(() => api.fetchMultisigRequests({ ...SIGNER, publickey: [] }));
        assert.throws(() => api.fetchMultisigRequests({ ...SIGNER, scheme: 'ml-dsa-87' }), /not implemented/, 'a scheme that is not implemented');
        assert.equal(hits.length, 0);
    });

    it('reports a record whose keys or signatures are not in the envelope forms', async () => {
        answer = { ...RECORD, authorizedSigners: [SIGNER.publickey[0]] };
        await assert.rejects(api.fetchMultisigRequests(SIGNER), (err: unknown) => err instanceof api.ApiError && /authorised signer that is not an object/.test(err.message));
        answer = { ...RECORD, authorizedSigners: [{ ...SIGNER, publickey: SIGNER.publickey[0] }] };
        await assert.rejects(api.fetchMultisigRequests(SIGNER), (err: unknown) => err instanceof api.ApiError && /no "publickey" list of strings/.test(err.message));
        answer = { ...RECORD, authorizedSigners: [{ ...SIGNER, publickey: [] }] };
        await assert.rejects(api.fetchMultisigRequests(SIGNER), (err: unknown) => err instanceof api.ApiError && /no "publickey" list of strings/.test(err.message));
        answer = { ...RECORD, authorizedSigners: [{ keysource: 'key', publickey: SIGNER.publickey }] };
        await assert.rejects(api.fetchMultisigRequests(SIGNER), (err: unknown) => err instanceof api.ApiError && /"scheme"/.test(err.message));
        answer = { ...RECORD, authorizedSigners: [{ publickey: SIGNER.publickey, scheme: SIGNER.scheme }] };
        await assert.rejects(api.fetchMultisigRequests(SIGNER), (err: unknown) => err instanceof api.ApiError && /"keysource"/.test(err.message));
        answer = { ...RECORD, authorizedSigners: [{ ...SIGNER, keysource: 'file' }] };
        await assert.rejects(api.fetchMultisigRequests(SIGNER), (err: unknown) => err instanceof api.ApiError && /unknown "keysource" value "file"/.test(err.message));
        answer = { ...RECORD, signatures: [{ ...ENVELOPE, signature: ENVELOPE.signature[0], receivedAt: 1 }] };
        await assert.rejects(api.fetchMultisigRequests(SIGNER), (err: unknown) => err instanceof api.ApiError && /no "signature" list of strings/.test(err.message));
        answer = { ...RECORD, signatures: [{ ...SIGNER, signature: ENVELOPE.signature, receivedAt: 1 }] };
        await assert.rejects(api.fetchMultisigRequests(SIGNER), (err: unknown) => err instanceof api.ApiError && /"signaturesource"/.test(err.message));
        answer = { ...RECORD, signatures: [{ ...ENVELOPE, signaturesource: 'text', receivedAt: 1 }] };
        await assert.rejects(api.fetchMultisigRequests(SIGNER), (err: unknown) => err instanceof api.ApiError && /unknown "signaturesource" value "text"/.test(err.message));
        // a key by location and a signature by hash are forms of the envelope too
        answer = { ...RECORD, authorizedSigners: [{ ...SIGNER, keysource: 'location' }], signatures: [{ ...ENVELOPE, signaturesource: 'hash', receivedAt: 1 }] };
        const [record] = await api.fetchMultisigRequests(SIGNER);
        assert.equal(record.authorizedSigners[0].keysource, 'location');
        assert.equal(record.signatures[0].signaturesource, 'hash');
    });

    /** Clears what the node server recorded and sets what it answers */
    function arrange(record: unknown, outcome?: unknown): void {
        answer = record;
        submission = outcome;
        hits.length = 0;
        bodies.length = 0;
    }

    it('parks an unsigned contract call with the sender\'s signature: one POST of { unsignedTx, signature } in the deterministic form', async () => {
        // built for the registered chain, as a client builds it; the signature is a hybrid envelope, both entries
        const unsignedTx = buildContractCallTx({ from: ACCOUNT, to: CONTRACT, method: 'addKey', data: { key: 'k1' }, codeHash: 'ab'.repeat(32), sandboxHash: 'cd'.repeat(32), sequence: 4, timestamp: 1760000000000, salt: '5a'.repeat(16) });
        arrange(RECORD);
        const parked = await api.createMultisigRequest(unsignedTx, HYBRID_ENVELOPE);
        assert.deepEqual(hits, ['POST /api/v1/multisig']);
        assert.equal(bodies[0], encodeDeterministicJSON({ unsignedTx, signature: HYBRID_ENVELOPE }, { asString: true }), 'the body is the deterministic JSON of the message');
        const sent = JSON.parse(bodies[0]) as { unsignedTx: Record<string, unknown>; signature: SignatureEnvelope };
        assert.deepEqual(Object.keys(sent), ['signature', 'unsignedTx']);
        assert.equal(sent.unsignedTx.chainId, CHAIN_ID.DEVNET_1, 'the chain id of the registration');
        assert.deepEqual(sent.unsignedTx.signature, [], 'the transaction itself carries no signature');
        assert.deepEqual(sent.signature, HYBRID_ENVELOPE, 'both entries of the hybrid key and signature, whole');
        // below the threshold: the record, and no submission
        assert.deepEqual(Object.keys(parked), ['record']);
        assert.equal(parked.record.id, RECORD.id);
        assert.equal(parked.record.thresholdM, 2);
        assert.deepEqual(parked.record.signatures[1], { ...HYBRID_ENVELOPE, receivedAt: 1760000000600 });

        // the sender's signature alone reached the threshold: the outcome of the node's submission comes with the record
        arrange({ ...RECORD, status: 'submitted', submittedTxId: 'd'.repeat(64) }, { status: 'submitted', txId: 'd'.repeat(64), response: 'included' });
        const submitted = await api.createMultisigRequest(unsignedTx, HYBRID_ENVELOPE);
        assert.deepEqual(submitted.submission, { status: 'submitted', txId: 'd'.repeat(64), response: 'included', reason: undefined });
        assert.equal(submitted.record.status, 'submitted');
        assert.equal(submitted.record.submittedTxId, 'd'.repeat(64));

        arrange(RECORD, { status: 'done' });
        await assert.rejects(api.createMultisigRequest(unsignedTx, HYBRID_ENVELOPE), (err: unknown) => err instanceof api.ApiError && /submission with the unknown status "done"/.test(err.message));
        arrange(RECORD, 'submitted');
        await assert.rejects(api.createMultisigRequest(unsignedTx, HYBRID_ENVELOPE), (err: unknown) => err instanceof api.ApiError && /submission that is not an object/.test(err.message));
        arrange({ ...RECORD, status: 'waiting' });
        await assert.rejects(api.createMultisigRequest(unsignedTx, HYBRID_ENVELOPE), (err: unknown) => err instanceof api.ApiError && /record with the unknown status "waiting"/.test(err.message));
    });

    it('reads one request by its id, and reports an unknown id with the node\'s code', async () => {
        arrange(RECORD);
        const record = await api.fetchMultisigRequest(RECORD.id);
        assert.deepEqual(hits, [`GET /api/v1/multisig/${RECORD.id}`]);
        assert.equal(record.id, RECORD.id);
        assert.deepEqual(record.unsignedTx, RECORD.unsignedTx, 'the unsigned transaction as it came');
        assert.deepEqual(record.authorizedSigners, [SIGNER, HYBRID_SIGNER]);
        assert.equal(record.submittedTxId, undefined);
        // an id is written into the path as one segment
        arrange(RECORD);
        await api.fetchMultisigRequest('a/b?c');
        assert.deepEqual(hits, ['GET /api/v1/multisig/a%2Fb%3Fc']);

        await assert.rejects(api.fetchMultisigRequest(UNKNOWN_ID), (err: unknown) => err instanceof api.ApiError && err.status === 404 && err.code === 'ERR_KEY_NOT_FOUND' && err.message === 'Unknown multisig request');
        arrange({ ...RECORD, unsignedTx: undefined });
        await assert.rejects(api.fetchMultisigRequest(RECORD.id), (err: unknown) => err instanceof api.ApiError && /no "unsignedTx" object/.test(err.message));
        arrange({ ...RECORD, unsignedTx: { ...RECORD.unsignedTx, sequence: '4' } });
        await assert.rejects(api.fetchMultisigRequest(RECORD.id), (err: unknown) => err instanceof api.ApiError && /"sequence"/.test(err.message));
        arrange({ ...RECORD, thresholdM: undefined });
        await assert.rejects(api.fetchMultisigRequest(RECORD.id), (err: unknown) => err instanceof api.ApiError && /"thresholdM"/.test(err.message));
    });

    it('uploads a signer\'s signature to the request, and returns the submission when it reached the threshold', async () => {
        arrange(RECORD);
        const answered = await api.sendMultisigSignature(RECORD.id, HYBRID_ENVELOPE);
        assert.deepEqual(hits, [`POST /api/v1/multisig/${RECORD.id}/signatures`]);
        assert.equal(bodies[0], encodeDeterministicJSON({ signature: HYBRID_ENVELOPE }, { asString: true }));
        assert.deepEqual((JSON.parse(bodies[0]) as { signature: SignatureEnvelope }).signature, HYBRID_ENVELOPE);
        assert.deepEqual(Object.keys(answered), ['record']);

        arrange({ ...RECORD, status: 'stale' }, { status: 'stale', reason: 'the sequence of the sender moved on' });
        const stale = await api.sendMultisigSignature(RECORD.id, ENVELOPE);
        assert.deepEqual(stale.submission, { status: 'stale', txId: undefined, response: undefined, reason: 'the sequence of the sender moved on' });
        assert.equal(stale.record.status, 'stale');
    });

    it('retries the submission of a request, and reports an answer without the outcome', async () => {
        arrange({ ...RECORD, status: 'submitted', submittedTxId: 'd'.repeat(64) }, { status: 'submitted', txId: 'd'.repeat(64) });
        const retried = await api.submitMultisigRequest(RECORD.id);
        assert.deepEqual(hits, [`POST /api/v1/multisig/${RECORD.id}/submit`]);
        assert.equal(bodies[0], '{}');
        assert.equal(retried.submission.status, 'submitted');
        assert.equal(retried.submission.txId, 'd'.repeat(64));
        assert.equal(retried.record.submittedTxId, 'd'.repeat(64));

        arrange(RECORD, { status: 'failed', reason: 'ERR_INSUFFICIENT_BALANCE' });
        assert.deepEqual((await api.submitMultisigRequest(RECORD.id)).submission, { status: 'failed', txId: undefined, response: undefined, reason: 'ERR_INSUFFICIENT_BALANCE' });
        arrange(RECORD);
        await assert.rejects(api.submitMultisigRequest(RECORD.id), (err: unknown) => err instanceof api.ApiError && /multisig submit has no "submission" object/.test(err.message));
    });
});

describe('Submission with the sequence the node names', () => {
    const TXID = 'b'.repeat(64);
    let node: Server;
    /** The answers of the node server to the next submissions, in order; an accepted submission when the list is empty */
    const refusals: { status: number; body: unknown }[] = [];
    const bodies: string[] = [];
    /** The sequences the transaction was built and signed with */
    const signedWith: number[] = [];
    const signedTransaction = async (sequence: number): Promise<TransactionSubmission> => {
        signedWith.push(sequence);
        return submissionOf({ type: 'transfer', sequence });
    };
    const bodyOf = (sequence: number): string => `{"detached":{"publicKeys":{},"signatures":{}},"transaction":{"sequence":${sequence},"type":"transfer"}}`;
    const refusal = (expected: unknown, code = 'ERR_INVALID_SEQUENCE'): { status: number; body: unknown } =>
        ({ status: 400, body: { error: code, message: 'refused', details: expected === undefined ? undefined : { expected } } });

    function arrange(...answers: { status: number; body: unknown }[]): void {
        refusals.length = 0;
        refusals.push(...answers);
        bodies.length = 0;
        signedWith.length = 0;
    }

    before(async () => {
        node = createServer((req, res) => {
            let data = '';
            req.on('data', chunk => { data += chunk; });
            req.on('end', () => {
                bodies.push(data);
                const next = refusals.shift() ?? { status: 200, body: { txid: TXID, status: 'included' } };
                res.writeHead(next.status, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(next.body));
            });
        });
        await new Promise<void>(resolve => node.listen(0, '127.0.0.1', resolve));
        const address = node.address();
        if (!address || typeof address === 'string') throw new Error('server has no port');
        api.configureApi(`http://127.0.0.1:${address.port}`);
    });

    after(async () => {
        await new Promise<void>(resolve => node.close(() => resolve()));
    });

    it('an accepted transaction is built, signed and submitted once', async () => {
        arrange();
        assert.deepEqual(await api.submitWithSequenceRetry(5, signedTransaction), { txid: TXID, status: 'included', sequence: 5, resubmitted: false });
        assert.deepEqual(signedWith, [5]);
        assert.deepEqual(bodies, [bodyOf(5)]);
    });

    it('a refused sequence: the transaction is built and signed again with the sequence the node names, and submitted once more', async () => {
        arrange(refusal(7));
        assert.deepEqual(await api.submitWithSequenceRetry(5, signedTransaction), { txid: TXID, status: 'included', sequence: 7, resubmitted: true });
        assert.deepEqual(signedWith, [5, 7]);
        assert.deepEqual(bodies, [bodyOf(5), bodyOf(7)]);
    });

    it('there is one second submission, never a loop: its refusal is thrown as it came', async () => {
        arrange(refusal(7), refusal(9));
        await assert.rejects(api.submitWithSequenceRetry(5, signedTransaction), (err: unknown) => err instanceof api.ApiError && err.code === 'ERR_INVALID_SEQUENCE' && (err.details as { expected: number }).expected === 9);
        assert.deepEqual(signedWith, [5, 7]);
        assert.equal(bodies.length, 2);
    });

    it('any other refusal, and a sequence refusal that names no usable sequence, is thrown without a second submission', async () => {
        const once = async (answer: { status: number; body: unknown }, check: (err: api.ApiError) => boolean): Promise<void> => {
            arrange(answer);
            await assert.rejects(api.submitWithSequenceRetry(5, signedTransaction), (err: unknown) => err instanceof api.ApiError && check(err));
            assert.deepEqual(signedWith, [5]);
            assert.equal(bodies.length, 1);
        };
        await once(refusal(7, 'ERR_INSUFFICIENT_BALANCE'), err => err.code === 'ERR_INSUFFICIENT_BALANCE' && err.status === 400);
        await once(refusal(undefined), err => err.code === 'ERR_INVALID_SEQUENCE');
        await once(refusal(5), err => err.code === 'ERR_INVALID_SEQUENCE', );
        await once(refusal('7'), err => err.code === 'ERR_INVALID_SEQUENCE');
        await once(refusal(7.5), err => err.code === 'ERR_INVALID_SEQUENCE');
        await once(refusal(0), err => err.code === 'ERR_INVALID_SEQUENCE');
        await once({ status: 500, body: { error: 'ERR_INTERNAL' } }, err => err.status === 500);
        // a failure of the signing itself is not a refusal of the node: nothing is submitted
        arrange();
        await assert.rejects(api.submitWithSequenceRetry(5, async () => { throw new Error('no key'); }), /no key/);
        assert.equal(bodies.length, 0);
    });
});

describe('Wallet history and cells from the read mirror', () => {
    const OTHER = 'SQ3rUkEVJCHbfqoX3hJoAuGXvtkDdHcWhz';
    const ROW = {
        txid: 'a'.repeat(64), type: 'transfer', from: ACCOUNT, to: OTHER, amount: '1.5', asset: 'SBRIT', timestamp: 1760000000000, blockCount: 12, position: 0,
        fee: { amount: '0.01', asset: 'SBRIT' },
        balanceChanges: [{ address: ACCOUNT, role: 'sent', change: '-1.5' }, { address: ACCOUNT, role: 'fee', change: '-0.01' }, { address: OTHER, role: 'received', change: '1.5' }]
    };
    const CALL = { txid: 'b'.repeat(64), type: 'contract_call', from: ACCOUNT, to: CONTRACT, amount: '0', asset: 'SBRIT', timestamp: 1760000000001, blockCount: 11, position: 2, method: 'addKey', balanceChanges: [{ address: CONTRACT, role: 'contract', change: '0' }] };
    const CELL_KEY = 'acc/' + ACCOUNT + ':balance SBRIT';
    let read: Server;
    /** What the read server answers on the wallet history route */
    let page: unknown = {};
    /** How the read server answers the cell route */
    let cell: { status: number; body: unknown } = { status: 200, body: {} };
    const hits: string[] = [];
    const bodies: string[] = [];

    before(async () => {
        read = createServer((req, res) => {
            hits.push(`${req.method} ${req.url}`);
            let data = '';
            req.on('data', chunk => { data += chunk; });
            req.on('end', () => {
                bodies.push(data);
                const answer = (req.url || '').startsWith('/api/v1/cell') ? cell : { status: 200, body: page };
                res.writeHead(answer.status, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(answer.body));
            });
        });
        await new Promise<void>(resolve => read.listen(0, '127.0.0.1', resolve));
        const address = read.address();
        if (!address || typeof address === 'string') throw new Error('server has no port');
        api.configureReadApi(`http://127.0.0.1:${address.port}`);
    });

    after(async () => {
        api.configureReadApi('');
        await new Promise<void>(resolve => read.close(() => resolve()));
    });

    function arrange(): void {
        hits.length = 0;
        bodies.length = 0;
    }

    it('asks the history of a whole wallet in one request and reads the page', async () => {
        arrange();
        page = { transactions: [ROW, CALL], next: 'cursor-1', height: 40 };
        const first = await api.fetchWalletTransactions([ACCOUNT, OTHER]);
        assert.deepEqual(hits, ['POST /api/v1/transactions/query']);
        assert.deepEqual(JSON.parse(bodies[0]), { addresses: [ACCOUNT, OTHER], limit: 20 }, 'the page of 20 when no limit is given, and no before');
        assert.equal(first.next, 'cursor-1');
        assert.equal(first.height, 40);
        assert.deepEqual(first.transactions[0], { ...ROW, method: undefined });
        assert.deepEqual(first.transactions[1], { ...CALL, fee: undefined }, 'a transaction that paid no fee has none');

        // the page of older transactions: before is the next of the previous page; the last page has no next
        arrange();
        page = { transactions: [], height: 40 };
        const last = await api.fetchWalletTransactions([ACCOUNT], 5, 'cursor-1');
        assert.deepEqual(JSON.parse(bodies[0]), { addresses: [ACCOUNT], limit: 5, before: 'cursor-1' });
        assert.deepEqual(last, { transactions: [], next: null, height: 40 });
    });

    it('refuses a wallet history without an address before anything is sent, and reports a page it cannot read', async () => {
        arrange();
        await assert.rejects(api.fetchWalletTransactions([]), (err: unknown) => err instanceof api.ApiError && /at least one address/.test(err.message));
        assert.equal(hits.length, 0);
        const refused = async (answer: unknown, text: RegExp): Promise<void> => {
            page = answer;
            await assert.rejects(api.fetchWalletTransactions([ACCOUNT]), (err: unknown) => err instanceof api.ApiError && text.test(err.message), String(text));
        };
        await refused({ height: 40 }, /no "transactions" list/);
        await refused({ transactions: [ROW] }, /"height"/);
        await refused({ transactions: ['junk'], height: 40 }, /transaction that is not an object/);
        await refused({ transactions: [{ ...ROW, asset: undefined }], height: 40 }, /"asset"/);
        await refused({ transactions: [{ ...ROW, amount: 1.5 }], height: 40 }, /"amount"/);
        await refused({ transactions: [{ ...ROW, balanceChanges: [] }], height: 40 }, /no "balanceChanges" list/);
        await refused({ transactions: [{ ...ROW, balanceChanges: ['junk'] }], height: 40 }, /balance change that is not an object/);
        await refused({ transactions: [{ ...ROW, balanceChanges: [{ address: ACCOUNT, role: 'burned', change: '-1' }] }], height: 40 }, /unknown role "burned"/);
        await refused({ transactions: [{ ...ROW, balanceChanges: [{ address: ACCOUNT, role: 'sent', change: '1e3' }] }], height: 40 }, /not a decimal amount: "1e3"/);
        await refused({ transactions: [{ ...ROW, fee: '0.01' }], height: 40 }, /fee that is not an object/);
    });

    it('reads one cell by its key, null while the mirror does not have it, and throws every other failure', async () => {
        arrange();
        cell = { status: 200, body: { key: CELL_KEY, value: { balance: '12.5' }, height: 40 } };
        assert.deepEqual(await api.fetchCell(CELL_KEY), { key: CELL_KEY, value: { balance: '12.5' }, height: 40 });
        assert.deepEqual(hits, [`GET /api/v1/cell?key=${encodeURIComponent(CELL_KEY)}`], 'the key is one value of the query');
        // a cell that is not a record: its text
        cell = { status: 200, body: { key: CELL_KEY, value: 'plain text', height: 41 } };
        assert.equal((await api.fetchCell(CELL_KEY))?.value, 'plain text');
        // the mirror does not have the cell: its 404 with the height it is at
        cell = { status: 404, body: { error: 'ERR_KEY_NOT_FOUND', message: 'No such cell', details: { height: 41 } } };
        assert.equal(await api.fetchCell(CELL_KEY), null);
        // a 404 of another kind is a failure, not an absent cell
        cell = { status: 404, body: { error: 'not found' } };
        await assert.rejects(api.fetchCell(CELL_KEY), (err: unknown) => err instanceof api.ApiError && err.status === 404);
        cell = { status: 400, body: { error: 'ERR_INVALID_KEY', message: 'Bad key', details: { height: 41 } } };
        await assert.rejects(api.fetchCell(CELL_KEY), (err: unknown) => err instanceof api.ApiError && err.status === 400 && err.code === 'ERR_INVALID_KEY');
        cell = { status: 200, body: { key: CELL_KEY, value: null, height: 41 } };
        await assert.rejects(api.fetchCell(CELL_KEY), (err: unknown) => err instanceof api.ApiError && /no "value" field/.test(err.message));
        cell = { status: 200, body: { key: CELL_KEY, value: 'x' } };
        await assert.rejects(api.fetchCell(CELL_KEY), (err: unknown) => err instanceof api.ApiError && /"height"/.test(err.message));
    });
});

describe('Address discovery from the read mirror', () => {
    const seed = hexToBytes('408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840');
    const addressAt = (accountIndex: number, addressIndex: number, scheme: SignatureScheme = SCHEME_ED25519): string => deriveAddressOnly(seed, scheme, accountIndex, addressIndex).address;
    let mirror: Server;
    let node: Server;
    let mirrorUrl = '';
    /** What the mirror reports for an address; any other address is unused: balance 0, sequence 0 */
    const used = new Map<string, { balance: string; sequence: number }>();
    /** The addresses the mirror was asked for, in the order asked, over all requests */
    const asked: string[] = [];
    /** The list of addresses of each request the mirror received */
    const requests: string[][] = [];
    const nodeHits: string[] = [];
    /** When set, what the mirror answers a list read with, in place of the accounts */
    let answer: ((list: string[]) => unknown) | null = null;

    /** The addresses of an account from index 0 to the last index */
    const range = (accountIndex: number, last: number, scheme: SignatureScheme = SCHEME_ED25519): string[] => span(accountIndex, 0, last, scheme);
    /** The addresses of an account from one index to another */
    const span = (accountIndex: number, from: number, to: number, scheme: SignatureScheme = SCHEME_ED25519): string[] => Array.from({ length: to - from + 1 }, (_, i) => addressAt(accountIndex, from + i, scheme));

    async function listen(server: Server): Promise<string> {
        await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
        const address = server.address();
        if (!address || typeof address === 'string') throw new Error('server has no port');
        return `http://127.0.0.1:${address.port}`;
    }

    function arrange(entries: Array<[string, { balance: string; sequence: number }]>): void {
        api.configureReadApi(mirrorUrl);
        used.clear();
        for (const [address, info] of entries) used.set(address, info);
        asked.length = 0;
        requests.length = 0;
        nodeHits.length = 0;
    }

    before(async () => {
        // The list read of the mirror, and nothing else: a one-address read would be a 404 here
        mirror = createServer((req, res) => {
            let data = '';
            req.on('data', chunk => { data += chunk; });
            req.on('end', () => {
                res.setHeader('Content-Type', 'application/json');
                if (req.method !== 'POST' || req.url !== '/api/v1/accounts/query') {
                    res.writeHead(404);
                    res.end(JSON.stringify({ error: 'ERR_NOT_FOUND', message: `no route ${req.method} ${req.url}` }));
                    return;
                }
                const list = (JSON.parse(data) as { addresses: string[] }).addresses;
                requests.push(list);
                asked.push(...list);
                if (list.length > api.MAX_ACCOUNTS_QUERY) {
                    res.writeHead(400);
                    res.end(JSON.stringify({ error: 'ERR_INVALID_JSON', message: `Too many addresses: ${list.length}, at most 100 in one request`, details: { field: 'addresses', max: 100 } }));
                    return;
                }
                res.writeHead(200);
                res.end(JSON.stringify(answer ? answer(list) : { accounts: list.map(address => ({ address, ...(used.get(address) ?? { balance: '0', sequence: 0 }) })), height: 7 }));
            });
        });
        node = createServer((req, res) => {
            nodeHits.push(`${req.method} ${req.url}`);
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'ERR_INTERNAL', message: 'the node must not be asked' }));
        });
        mirrorUrl = await listen(mirror);
        api.configureApi(await listen(node));
    });

    after(async () => {
        api.configureReadApi('');
        await new Promise<void>(resolve => mirror.close(() => resolve()));
        await new Promise<void>(resolve => node.close(() => resolve()));
    });

    it('a wallet with no used address: one request, which fills its room with accounts 0 and 1, and nothing is found', async () => {
        arrange([]);
        const result = await api.discoverAddresses(seed, SCHEME_ED25519);
        assert.deepEqual(result, { addresses: [], metadata: {} });
        assert.equal(ADDRESS_GAP_LIMIT, 20);
        assert.equal(api.MAX_ACCOUNTS_QUERY, 100);
        assert.deepEqual(requests, [[...range(0, 49), ...range(1, 49)]]);
        assert.deepEqual(nodeHits, []);
    });

    it('scans each account until the gap limit of unused addresses in a row, and the accounts until one has no used address: a second request only for the account the first did not hold', async () => {
        arrange([
            [addressAt(0, 0), { balance: '1.5', sequence: 0 }],
            [addressAt(0, 19), { balance: '0', sequence: 4 }],
            [addressAt(1, 2), { balance: '0.00000001', sequence: 1 }],
            // account 2 has no used address, so account 3 is never read
            [addressAt(3, 0), { balance: '7', sequence: 0 }]
        ]);
        const result = await api.discoverAddresses(seed, SCHEME_ED25519);
        assert.deepEqual(result.addresses, [
            { ...deriveAddressOnly(seed, SCHEME_ED25519, 0, 0), accountIndex: 0, addressIndex: 0, balance: '1.5', sequence: 0 },
            { ...deriveAddressOnly(seed, SCHEME_ED25519, 0, 19), accountIndex: 0, addressIndex: 19, balance: '0', sequence: 4 },
            { ...deriveAddressOnly(seed, SCHEME_ED25519, 1, 2), accountIndex: 1, addressIndex: 2, balance: '0.00000001', sequence: 1 }
        ]);
        assert.equal((result.addresses[0] as unknown as Record<string, unknown>).keysecret, undefined, 'no secret');
        assert.deepEqual(result.metadata, { lastUsedAddress: { 0: 19, 1: 2 } });
        // the first request holds what the rule needs of accounts 0 and 1; account 1 is used, so account 2 is asked about, alone
        assert.deepEqual(requests, [[...range(0, 49), ...range(1, 49)], range(2, 99)]);
        assert.deepEqual(nodeHits, []);
    });

    it('an address at the gap limit after the last used one is not found; one before it is', async () => {
        arrange([[addressAt(0, 0), { balance: '1', sequence: 0 }], [addressAt(0, 21), { balance: '1', sequence: 0 }]]);
        // index 21 is read, in the room of the request, and it is used: the rule still does not count it
        assert.deepEqual((await api.discoverAddresses(seed, SCHEME_ED25519)).addresses.map(a => a.addressIndex), [0]);
        assert.deepEqual(requests, [[...range(0, 49), ...range(1, 49)]]);
        arrange([[addressAt(0, 0), { balance: '1', sequence: 0 }], [addressAt(0, 20), { balance: '1', sequence: 0 }]]);
        const result = await api.discoverAddresses(seed, SCHEME_ED25519);
        assert.deepEqual(result.addresses.map(a => a.addressIndex), [0, 20]);
        assert.deepEqual(result.metadata, { lastUsedAddress: { 0: 20 } });
        assert.equal(requests.length, 1);
    });

    it('reads beyond the range the metadata tracks, keeps the rest of the metadata and does not change what it was given', async () => {
        // account 1 is opened and has handed out two addresses, none of them used yet
        const metadata: WalletMetadata = { kind: 'mnemonic', lastUsedAddress: { 0: 25, 1: 1 }, addressLabels: { [addressAt(0, 1)]: 'savings' } };
        const snapshot = JSON.stringify(metadata);
        arrange([[addressAt(0, 44), { balance: '2', sequence: 0 }]]);
        const result = await api.discoverAddresses(seed, SCHEME_ED25519, metadata);
        assert.deepEqual(result.addresses.map(a => [a.accountIndex, a.addressIndex]), [[0, 44]]);
        assert.deepEqual(result.metadata, { kind: 'mnemonic', lastUsedAddress: { 0: 44, 1: 1 }, addressLabels: { [addressAt(0, 1)]: 'savings' } });
        // one request for the tracked ranges plus the gap limit, of accounts 0 and 1, and the first addresses of account 2;
        // the used address at index 44 needs account 0 read to index 64, which the first request did not hold
        assert.deepEqual(requests, [[...range(0, 49), ...range(1, 25), ...range(2, 23)], span(0, 50, 149)]);
        assert.equal(JSON.stringify(metadata), snapshot);
        // a tracked index above the highest used one stays
        arrange([[addressAt(0, 0), { balance: '2', sequence: 0 }]]);
        const kept = await api.discoverAddresses(seed, SCHEME_ED25519, { lastUsedAddress: { 0: 30 } });
        assert.deepEqual(kept.metadata, { lastUsedAddress: { 0: 30 } });
        assert.deepEqual(requests, [[...range(0, 65), ...range(1, 33)]]);
    });

    it('discovers with the scheme of the wallet: the addresses of another scheme are other addresses', async () => {
        arrange([[addressAt(0, 0), { balance: '1', sequence: 0 }], [addressAt(0, 1, SCHEME_SECP256K1), { balance: '3', sequence: 0 }]]);
        const k1 = await api.discoverAddresses(seed, SCHEME_SECP256K1);
        assert.deepEqual(k1.addresses, [{ ...deriveAddressOnly(seed, SCHEME_SECP256K1, 0, 1), accountIndex: 0, addressIndex: 1, balance: '3', sequence: 0 }]);
        assert.deepEqual(requests, [[...range(0, 49, SCHEME_SECP256K1), ...range(1, 49, SCHEME_SECP256K1)]]);
        const ed = await api.discoverAddresses(seed, SCHEME_ED25519);
        assert.deepEqual(ed.addresses.map(a => a.address), [addressAt(0, 0)]);
    });

    it('refuses while no read address is configured, and never asks the node', async () => {
        arrange([[addressAt(0, 0), { balance: '1', sequence: 0 }]]);
        api.configureReadApi('');
        await assert.rejects(api.discoverAddresses(seed, SCHEME_ED25519), (err: unknown) => err instanceof api.ApiError && /read API address is required/.test(err.message));
        assert.deepEqual(asked, []);
        assert.deepEqual(nodeHits, []);
    });

    describe('The list read of accounts', () => {
        it('answers one entry per address asked, in the order asked, a repeated and an unknown address included', async () => {
            arrange([[addressAt(0, 1), { balance: '2.5', sequence: 4 }]]);
            const list = [addressAt(0, 3), addressAt(0, 1), addressAt(0, 3)];
            assert.deepEqual(await api.fetchAccounts(list), [
                { address: addressAt(0, 3), balance: '0', sequence: 0 },
                { address: addressAt(0, 1), balance: '2.5', sequence: 4 },
                { address: addressAt(0, 3), balance: '0', sequence: 0 }
            ]);
            assert.deepEqual(requests, [list]);
            assert.deepEqual(nodeHits, []);
        });

        it('splits a list above the maximum into requests of the maximum, and makes no request for an empty list', async () => {
            arrange([[addressAt(0, 249), { balance: '1', sequence: 0 }]]);
            const list = range(0, 249);
            const infos = await api.fetchAccounts(list);
            assert.deepEqual(infos.map(info => info.address), list);
            assert.deepEqual(infos[249], { address: addressAt(0, 249), balance: '1', sequence: 0 });
            assert.deepEqual(requests.map(r => r.length), [100, 100, 50]);
            assert.deepEqual(requests.flat(), list);
            arrange([]);
            assert.deepEqual(await api.fetchAccounts([]), []);
            assert.deepEqual(requests, []);
        });

        it('reports an answer that is not the list asked, and passes on a refusal of the mirror', async () => {
            const list = range(0, 2);
            const fails = async (body: (asked: string[]) => unknown, text: RegExp): Promise<void> => {
                arrange([]);
                answer = body;
                try {
                    await assert.rejects(api.fetchAccounts(list), (err: unknown) => err instanceof api.ApiError && text.test(err.message));
                } finally {
                    answer = null;
                }
            };
            const entry = (address: string): unknown => ({ address, balance: '0', sequence: 0 });
            await fails(() => ({ height: 7 }), /no "accounts" list/);
            await fails(asked => ({ accounts: asked.slice(1).map(entry) }), /2 accounts for 3 addresses/);
            await fails(asked => ({ accounts: [...asked].reverse().map(entry) }), /was asked/);
            await fails(asked => ({ accounts: asked.map(address => ({ address, sequence: 0 })) }), /no "balance" field/);
            await fails(asked => ({ accounts: asked.map(address => ({ address, balance: '0', sequence: '0' })) }), /no numeric "sequence" field/);
            await fails(() => ({ accounts: [1, 2, 3] }), /not an object/);
        });
    });

    describe('Accounts and addresses of a wallet, made in sequence', () => {
        const refused = (reason: api.WalletRuleReason, accountIndex: number) => (err: unknown): boolean =>
            err instanceof api.WalletRuleError && err.reason === reason && err.accountIndex === accountIndex;
        const paid = { balance: '1', sequence: 0 };

        it('hands out the next address of account 0, index 1 first, with no secret and without a read while the gap limit cannot be reached', async () => {
            arrange([]);
            const first = await api.nextWalletAddress(seed, SCHEME_ED25519, undefined, 0);
            assert.deepEqual(first, { address: { ...deriveAddressOnly(seed, SCHEME_ED25519, 0, 1), accountIndex: 0, addressIndex: 1 }, metadata: { lastUsedAddress: { 0: 1 } } });
            const second = await api.nextWalletAddress(seed, SCHEME_ED25519, first.metadata, 0);
            assert.equal(second.address.addressIndex, 2);
            assert.equal(second.address.address, addressAt(0, 2));
            // index 19 is the last one a wallet with no used address gets
            const last = await api.nextWalletAddress(seed, SCHEME_ED25519, { lastUsedAddress: { 0: 18 } }, 0);
            assert.deepEqual(last.metadata, { lastUsedAddress: { 0: 19 } });
            assert.deepEqual(asked, []);
            assert.deepEqual(nodeHits, []);
        });

        it('refuses a new address while the gap limit of unused addresses lies after the last used one', async () => {
            arrange([]);
            await assert.rejects(api.nextWalletAddress(seed, SCHEME_ED25519, { lastUsedAddress: { 0: 19 } }, 0), refused('address-gap', 0));
            assert.deepEqual(requests, [span(0, 0, 19)]);
            // the used address is 20 addresses back: 20 unused ones lie after it
            arrange([[addressAt(0, 5), paid]]);
            await assert.rejects(api.nextWalletAddress(seed, SCHEME_ED25519, { lastUsedAddress: { 0: 25 } }, 0), refused('address-gap', 0));
            assert.deepEqual(requests, [span(0, 6, 25)]);
        });

        it('hands out a new address when a used address lies inside the gap limit, by balance or by sequence', async () => {
            arrange([[addressAt(0, 0), paid]]);
            const atLimit = await api.nextWalletAddress(seed, SCHEME_ED25519, { lastUsedAddress: { 0: 19 } }, 0);
            assert.equal(atLimit.address.addressIndex, 20);
            assert.deepEqual(requests, [span(0, 0, 19)]);
            arrange([[addressAt(0, 6), { balance: '0', sequence: 2 }]]);
            const further = await api.nextWalletAddress(seed, SCHEME_ED25519, { lastUsedAddress: { 0: 25 } }, 0);
            assert.deepEqual(further.metadata, { lastUsedAddress: { 0: 26 } });
            // never more than one request, of the last 20 addresses handed out
            assert.deepEqual(requests, [span(0, 6, 25)]);
        });

        it('refuses an address of an account that is not opened, without a read', async () => {
            arrange([[addressAt(0, 0), paid]]);
            await assert.rejects(api.nextWalletAddress(seed, SCHEME_ED25519, {}, 1), refused('account-not-opened', 1));
            await assert.rejects(api.nextWalletAddress(seed, SCHEME_ED25519, { lastUsedAddress: { 0: 3, 1: 0 } }, 4), refused('account-not-opened', 4));
            await assert.rejects(api.nextWalletAddress(seed, SCHEME_ED25519, {}, -1), refused('account-not-opened', -1));
            assert.deepEqual(asked, []);
        });

        it('opens the accounts in their order, each only after the latest one has a used address', async () => {
            arrange([]);
            await assert.rejects(api.addWalletAccount(seed, SCHEME_ED25519, undefined), refused('account-not-used', 0));
            assert.deepEqual(asked, [addressAt(0, 0)]);

            arrange([[addressAt(0, 2), paid]]);
            const one = await api.addWalletAccount(seed, SCHEME_ED25519, { lastUsedAddress: { 0: 3 } });
            assert.deepEqual(one, { address: { ...deriveAddressOnly(seed, SCHEME_ED25519, 1, 0), accountIndex: 1, addressIndex: 0 }, metadata: { lastUsedAddress: { 0: 3, 1: 0 } } });
            // one request with every address the latest account has handed out
            assert.deepEqual(requests, [range(0, 3)]);

            // account 1 is the latest now and is empty: no account 2, but account 1 hands out addresses
            asked.length = 0;
            requests.length = 0;
            await assert.rejects(api.addWalletAccount(seed, SCHEME_ED25519, one.metadata), refused('account-not-used', 1));
            assert.deepEqual(asked, [addressAt(1, 0)]);
            const next = await api.nextWalletAddress(seed, SCHEME_ED25519, one.metadata, 1);
            assert.deepEqual(next.metadata, { lastUsedAddress: { 0: 3, 1: 1 } });
            assert.equal(next.address.address, addressAt(1, 1));

            arrange([[addressAt(0, 2), paid], [addressAt(1, 1), { balance: '0', sequence: 1 }]]);
            const two = await api.addWalletAccount(seed, SCHEME_ED25519, next.metadata);
            assert.deepEqual(two.metadata, { lastUsedAddress: { 0: 3, 1: 1, 2: 0 } });
            assert.equal(two.address.address, addressAt(2, 0));
            assert.deepEqual(requests, [range(1, 1)]);
            assert.deepEqual(nodeHits, []);
        });

        it('what the two give is what discovery finds again from the seed alone', async () => {
            arrange([[addressAt(0, 0), paid]]);
            const account = await api.addWalletAccount(seed, SCHEME_ED25519, undefined);
            let metadata = account.metadata;
            for (let i = 0; i < 5; i++) metadata = (await api.nextWalletAddress(seed, SCHEME_ED25519, metadata, 1)).metadata;
            assert.deepEqual(metadata, { lastUsedAddress: { 1: 5 } });
            arrange([[addressAt(0, 0), paid], [addressAt(1, 5), { balance: '3', sequence: 0 }]]);
            const found = await api.discoverAddresses(seed, SCHEME_ED25519);
            assert.deepEqual(found.addresses.map(a => [a.accountIndex, a.addressIndex]), [[0, 0], [1, 5]]);
            assert.deepEqual(found.metadata, { lastUsedAddress: { 0: 0, 1: 5 } });
            assert.equal(requests.length, 2, 'accounts 0 and 1 in the first request, account 2 in the second');
        });

        it('opening a wallet from its file, with nothing new on the chain, is one request', async () => {
            const metadata: WalletMetadata = { lastUsedAddress: { 0: 7, 1: 12 } };
            const chain: Array<[string, { balance: string; sequence: number }]> = [[addressAt(0, 7), paid], [addressAt(1, 3), paid], [addressAt(1, 12), { balance: '0', sequence: 9 }]];
            arrange(chain);
            const found = await api.discoverAddresses(seed, SCHEME_ED25519, metadata);
            assert.deepEqual(found.addresses.map(a => [a.accountIndex, a.addressIndex]), [[0, 7], [1, 3], [1, 12]]);
            assert.deepEqual(found.metadata, metadata);
            // accounts 0 and 1 to their tracked index plus the gap limit and the first addresses of account 2: 81 addresses, the room filled
            assert.equal(requests.length, 1);
            assert.equal(requests[0].length, api.MAX_ACCOUNTS_QUERY);

            // a wallet with more addresses in play than a request takes: requests of the maximum, and nothing read ahead
            const larger: WalletMetadata = { lastUsedAddress: { 0: 7, 1: 12, 2: 0 } };
            arrange(chain);
            const same = await api.discoverAddresses(seed, SCHEME_ED25519, larger);
            assert.deepEqual(same.addresses, found.addresses);
            assert.deepEqual(same.metadata, larger);
            assert.deepEqual(requests.map(r => r.length), [100, 2]);
            assert.deepEqual(requests.flat(), [...range(0, 27), ...range(1, 32), ...range(2, 20), ...range(3, 19)]);
        });

        it('keeps the rest of the metadata and does not change what it was given', async () => {
            const metadata: WalletMetadata = { kind: 'mnemonic', lastUsedAddress: { 0: 1 }, addressLabels: { [addressAt(0, 1)]: 'fromAlice' } };
            const snapshot = JSON.stringify(metadata);
            arrange([[addressAt(0, 1), paid]]);
            const address = await api.nextWalletAddress(seed, SCHEME_ED25519, metadata, 0);
            assert.deepEqual(address.metadata, { kind: 'mnemonic', lastUsedAddress: { 0: 2 }, addressLabels: { [addressAt(0, 1)]: 'fromAlice' } });
            const account = await api.addWalletAccount(seed, SCHEME_ED25519, metadata);
            assert.deepEqual(account.metadata, { kind: 'mnemonic', lastUsedAddress: { 0: 1, 1: 0 }, addressLabels: { [addressAt(0, 1)]: 'fromAlice' } });
            assert.equal(JSON.stringify(metadata), snapshot);
        });

        it('a read that fails is an ApiError, not a refusal, and the node is never asked', async () => {
            arrange([[addressAt(0, 0), paid]]);
            api.configureReadApi('');
            const notARefusal = (err: unknown): boolean => err instanceof api.ApiError && !(err instanceof api.WalletRuleError) && /read API address is required/.test(err.message);
            await assert.rejects(api.addWalletAccount(seed, SCHEME_ED25519, undefined), notARefusal);
            await assert.rejects(api.nextWalletAddress(seed, SCHEME_ED25519, { lastUsedAddress: { 0: 19 } }, 0), notARefusal);
            assert.deepEqual(asked, []);
            assert.deepEqual(nodeHits, []);
        });
    });
});
describe('the history entries of a wallet transaction', () => {
    const TXID = 'ab'.repeat(32);
    const record = (over: Partial<api.WalletTransactionRecord> = {}): api.WalletTransactionRecord => ({
        txid: TXID, type: 'transfer', from: 'A', to: 'B', amount: '1.5', asset: 'SBRIT', timestamp: 1700000000000,
        blockCount: 5, position: 0, fee: { amount: '0.01', asset: 'SBRIT' }, balanceChanges: [], ...over
    });

    it('the sender of a transfer: a send to the recipient, the fee taken out of the change and given beside it', () => {
        assert.deepEqual(api.walletHistoryEntries(record({ balanceChanges: [{ address: 'A', role: 'sent', change: '-1.51' }] })), [
            { walletAddress: 'A', category: 'send', amount: '-1.5', fee: '0.01', otherParty: 'B' }
        ]);
    });

    it('the recipient of a transfer: a receive without a fee', () => {
        assert.deepEqual(api.walletHistoryEntries(record({ balanceChanges: [{ address: 'B', role: 'received', change: '1.5' }] })), [
            { walletAddress: 'B', category: 'receive', amount: '1.5', otherParty: 'B' }
        ]);
    });

    it('a transfer between two addresses of the wallet: one entry for each change, in the mirror\'s order', () => {
        const entries = api.walletHistoryEntries(record({ balanceChanges: [{ address: 'B', role: 'received', change: '1.5' }, { address: 'A', role: 'sent', change: '-1.51' }] }));
        assert.deepEqual(entries.map(entry => [entry.walletAddress, entry.category, entry.amount, entry.fee]), [['B', 'receive', '1.5', undefined], ['A', 'send', '-1.5', '0.01']]);
    });

    it('the sender\'s own change of a call that moved no value: a send of zero with the fee', () => {
        assert.deepEqual(api.walletHistoryEntries(record({ type: 'contract_call', to: 'C', amount: '0', method: 'ping', balanceChanges: [{ address: 'A', role: 'sent', change: '-0.01' }] })), [
            { walletAddress: 'A', category: 'send', amount: '0', fee: '0.01', otherParty: 'C' }
        ]);
    });

    it('an address a contract paid or took from: the sign of the change decides, and no fee', () => {
        const entries = api.walletHistoryEntries(record({ type: 'contract_call', to: 'C', amount: '0', balanceChanges: [{ address: 'X', role: 'contract', change: '25' }, { address: 'Y', role: 'contract', change: '-25' }, { address: 'Z', role: 'contract', change: '0' }] }));
        assert.deepEqual(entries, [
            { walletAddress: 'X', category: 'receive', amount: '25', otherParty: 'X' },
            { walletAddress: 'Y', category: 'send', amount: '-25', otherParty: 'C' },
            { walletAddress: 'Z', category: 'receive', amount: '0', otherParty: 'Z' }
        ]);
    });

    it('a sender whose balance went up in the same transaction: a receive, and the fee it paid is still given', () => {
        assert.deepEqual(api.walletHistoryEntries(record({ type: 'contract_call', to: 'C', amount: '0', balanceChanges: [{ address: 'A', role: 'sent', change: '9.99' }] })), [
            { walletAddress: 'A', category: 'receive', amount: '10', fee: '0.01', otherParty: 'A' }
        ]);
    });

    it('a mint allocation: a receive, the transaction has no fee', () => {
        assert.deepEqual(api.walletHistoryEntries(record({ type: 'mint', from: 'SYSTEM_MINT', to: 'SYSTEM_MINT', amount: '0', fee: undefined, balanceChanges: [{ address: 'V', role: 'received', change: '50' }] })), [
            { walletAddress: 'V', category: 'receive', amount: '50', otherParty: 'V' }
        ]);
    });

    it('the attester credited the fee: a receive of the fee amount', () => {
        assert.deepEqual(api.walletHistoryEntries(record({ balanceChanges: [{ address: 'N', role: 'fee', change: '0.01' }] })), [
            { walletAddress: 'N', category: 'receive', amount: '0.01', otherParty: 'N' }
        ]);
    });

    it('a fee in another asset than the transaction\'s is not taken out of the change', () => {
        assert.deepEqual(api.walletHistoryEntries(record({ fee: { amount: '0.01', asset: 'OTHER' }, balanceChanges: [{ address: 'A', role: 'sent', change: '-1.5' }] })), [
            { walletAddress: 'A', category: 'send', amount: '-1.5', otherParty: 'B' }
        ]);
    });

    it('gives amounts as plain decimals without trailing zeros, also the smallest unit', () => {
        const entries = api.walletHistoryEntries(record({ balanceChanges: [{ address: 'A', role: 'sent', change: '-0.01000001' }, { address: 'B', role: 'received', change: '0.00000001' }, { address: 'D', role: 'received', change: '2.50' }] }));
        assert.deepEqual(entries.map(entry => entry.amount), ['-0.00000001', '0.00000001', '2.5']);
    });

    it('gives no entry for a transaction without balance changes, and refuses a change that is not a decimal', () => {
        assert.deepEqual(api.walletHistoryEntries(record()), []);
        assert.throws(() => api.walletHistoryEntries(record({ balanceChanges: [{ address: 'A', role: 'sent', change: '1e2' }] })), /Not a decimal amount: 1e2/);
    });
});

describe('the texts of an error for a user', () => {
    it('describeApiError: the message with the code of the node or the mirror, or the message alone', () => {
        assert.equal(api.describeApiError(new api.ApiError('Insufficient balance', 400, 'ERR_INSUFFICIENT_BALANCE')), 'Insufficient balance [ERR_INSUFFICIENT_BALANCE]');
        assert.equal(api.describeApiError(new api.ApiError('The read API did not answer')), 'The read API did not answer');
        assert.equal(api.describeApiError(new api.ApiError('Not found', 404, '')), 'Not found');
        assert.equal(api.describeApiError(new Error('the file is locked')), 'the file is locked');
        assert.equal(api.describeApiError('plain text'), 'plain text');
        assert.equal(api.describeApiError(undefined), 'undefined');
    });

    it('describeWalletRule: the gap of unused addresses, with the limit of the SDK', () => {
        const error = new api.WalletRuleError('Account 2 has 20 unused addresses after its last used one', 'address-gap', 2);
        assert.equal(api.describeWalletRule(error), `Account 2 already has ${ADDRESS_GAP_LIMIT} addresses that wait for a payment. A new address can be made after one of them has been paid. No address was made.`);
        assert.equal(ADDRESS_GAP_LIMIT, 20);
    });

    it('describeWalletRule: the latest account that has not been used', () => {
        const error = new api.WalletRuleError('Account 3 has no used address yet', 'account-not-used', 3);
        assert.equal(api.describeWalletRule(error), 'Account 3, the latest account, has not received a payment yet. A new account can be added after it has. No account was added.');
    });

    it('describeWalletRule: any other rule gives its own message and says nothing was changed', () => {
        const error = new api.WalletRuleError('Account 9 is not an opened account of the wallet', 'account-not-opened', 9);
        assert.equal(api.describeWalletRule(error), 'Account 9 is not an opened account of the wallet. Nothing was changed.');
    });
});

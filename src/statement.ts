/**
 * Off-chain contract statements.
 *
 * A party signs a statement about a contract off chain, someone else submits it in a contract call, and the
 * contract verifies the signature through the sandbox's crypto.verify over the same canonical string. The string
 * is `<kind>|<chainId>|<cid>|<fields joined by |>`, no escaping, so no field may contain '|'; the signer's public
 * key is one of the fields, placed where the contract's own preimage puts it, as the public key string a person
 * handles (encodePublicKey: Base32, begins with 'P', carries its scheme and a checksum); Base32 has no '|'. The
 * signed statement carries the signature envelope. The chain id and the contract id inside the string mean a statement
 * cannot be replayed on another chain or against another contract.
 *
 * A statement carries no protocol version: it is signed and verified with the SDK's sign and verify. A scheme the
 * protocol version does not accept signs no statement and verifies none. A statement carries the chain id of the
 * network of the program, stated once with configureNetwork. While no network is stated every function here that
 * signs or verifies throws: a statement is never answered as not valid because the program did not state its network.
 *
 * The chain id inside the string is the registered one: the signers take none and write it, and the verifiers
 * refuse a statement that carries the chain id of another chain.
 *
 * The first kind is the external payment contract's buyer acceptance (design: docs/contracts/external-payment-design.md,
 * section 8, in the blockchain repository): the buyer holds no SBRIT and never sends a transaction; the wallet signs
 * the acceptance, hands it to the seller over a personal channel, and the seller submits it with `accept`.
 */

import { SALE_ACCEPTANCE_KIND } from 'streembit-bc-types';
import type { ContractStatement, SignedContractStatement, SignedSaleAcceptance, TxSignParam } from 'streembit-bc-types';
import { sign, verify } from './signing';
import { requireStatedNetwork, statedChainId } from './versioned';
import { encodePublicKey } from './utility';
import { createUserAddress } from './address';
import { bytesToHex, utf8ToBytes } from './encoding';

function requireField(name: string, value: unknown): string {
    if (typeof value !== 'string' || value.length === 0) {
        throw new Error(`${name} is required`);
    }
    if (value.includes('|')) {
        throw new Error(`${name} must not contain '|'`);
    }
    return value;
}

/** The canonical string of a statement, the bytes both the signer and the contract hash */
export function contractStatementPreimage(statement: ContractStatement): string {
    const kind = requireField('kind', statement.kind);
    if (!Number.isInteger(statement.chainId) || statement.chainId <= 0) {
        throw new Error('chainId must be a positive integer');
    }
    const cid = requireField('cid', statement.cid);
    const fields = statement.fields.map((field, index) => requireField(`fields[${index}]`, field));
    return [kind, String(statement.chainId), cid, ...fields].join('|');
}

/** The hex the SDK's sign and the sandbox's crypto.verify take: the UTF-8 bytes of the canonical string */
export function contractStatementHex(statement: ContractStatement): string {
    return bytesToHex(utf8ToBytes(contractStatementPreimage(statement)));
}

/** What a statement to sign is given as: its kind, its contract and its fields. The chain id is the registered one. */
export type ContractStatementFields = Omit<ContractStatement, 'chainId'>;

/**
 * Signs a statement with a key pair, for the registered chain; the signer's public key string must be among the
 * fields, where the contract expects it. Throws while no network is stated.
 */
export async function signContractStatement(statement: ContractStatementFields, key: TxSignParam): Promise<SignedContractStatement> {
    const chainId = statedChainId();
    if (!statement.fields.includes(encodePublicKey(key))) {
        throw new Error('The signer public key must be one of the statement fields');
    }
    const complete: ContractStatement = { kind: statement.kind, chainId, cid: statement.cid, fields: [...statement.fields] };
    const signature = await sign(contractStatementHex(complete), key);
    return { ...complete, signature };
}

/**
 * True when the statement is of the registered chain, the envelope verifies over the canonical string and its
 * public key, as its string, is one of the fields. False for a statement that does not verify, whatever its form,
 * and for one that carries another chain id. Throws while no network is stated.
 */
export function verifyContractStatement(signed: SignedContractStatement): boolean {
    requireStatedNetwork();
    try {
        const envelope = signed.signature;
        if (signed.chainId !== statedChainId()) {
            return false;
        }
        if (!envelope || !signed.fields.includes(encodePublicKey(envelope))) {
            return false;
        }
        return verify(contractStatementHex(signed), envelope);
    } catch {
        return false;
    }
}

// ============================================================================
// The sale acceptance of the external payment contract
// Fields, in the contract's order: saleId, buyerAddress, buyerPublicKey, btcRefundAddress.
// buyerPublicKey is the buyer's public key string (encodePublicKey); the signed acceptance carries the envelope.
// Strict rule: buyerAddress is the address of the buyer's keys; the SDK derives it and never takes one.
// ============================================================================

export interface SaleAcceptanceFields {
    cid: string;
    saleId: string;
    btcRefundAddress: string;
}

function acceptanceStatement(acceptance: SignedSaleAcceptance | (SaleAcceptanceFields & { buyerAddress: string; buyerPublicKey: string; chainId: number })): ContractStatement {
    return {
        kind: SALE_ACCEPTANCE_KIND,
        chainId: acceptance.chainId,
        cid: acceptance.cid,
        fields: [acceptance.saleId, acceptance.buyerAddress, acceptance.buyerPublicKey, acceptance.btcRefundAddress]
    };
}

/** The buyer signs the acceptance of a sale, for the registered chain, with the key pair of the SBRIT address the coins go to. Throws while no network is stated. */
export async function signSaleAcceptance(fields: SaleAcceptanceFields, key: TxSignParam): Promise<SignedSaleAcceptance> {
    const chainId = statedChainId();
    const buyerPublicKey = encodePublicKey(key);
    const buyerAddress = createUserAddress(key);
    const acceptance = { ...fields, chainId, buyerAddress, buyerPublicKey };
    const signed = await signContractStatement(acceptanceStatement(acceptance), key);
    return { chainId, cid: fields.cid, saleId: fields.saleId, buyerAddress, buyerPublicKey, btcRefundAddress: fields.btcRefundAddress, signature: signed.signature };
}

/**
 * The seller's wallet checks an imported acceptance before submitting it: the envelope verifies over the contract
 * string, its public key, as its string, is buyerPublicKey, and the credited address is the address of that key.
 * Throws while no network is stated.
 */
export function verifySaleAcceptance(acceptance: SignedSaleAcceptance): boolean {
    requireStatedNetwork();
    try {
        const envelope = acceptance.signature;
        if (!envelope || encodePublicKey(envelope) !== acceptance.buyerPublicKey) {
            return false;
        }
        if (createUserAddress(envelope) !== acceptance.buyerAddress) {
            return false;
        }
        return verifyContractStatement({ ...acceptanceStatement(acceptance), signature: envelope });
    } catch {
        return false;
    }
}

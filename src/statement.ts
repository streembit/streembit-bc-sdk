/**
 * Off-chain contract statements.
 *
 * A party signs a statement about a contract off chain, someone else submits it in a contract call, and the
 * contract verifies the signature through the sandbox's crypto.verify over the same canonical string. The string
 * is `<kind>|<chainId>|<cid>|<fields joined by |>`, no escaping, so no field may contain '|'; the signer's public
 * key is one of the fields, placed where the contract's own preimage puts it, as one string: the secp256k1 key in
 * hex directly followed by the ML-DSA key in Base64 (joinPublicKey), 2,670 characters; Base64 has no '|'. The signed
 * statement carries the signature envelope. The chain id and the contract id inside the string mean a statement
 * cannot be replayed on another chain or against another contract.
 *
 * The first kind is the external payment contract's buyer acceptance (design: docs/contracts/external-payment-design.md,
 * section 8, in the blockchain repository): the buyer holds no SBRIT and never sends a transaction; the wallet signs
 * the acceptance, hands it to the seller over a personal channel, and the seller submits it with `accept`.
 */

import { SALE_ACCEPTANCE_KIND, SCHEME_SECP256K1_MLDSA65 } from 'streembit-bc-types';
import type { ContractStatement, SignedContractStatement, SignedSaleAcceptance } from 'streembit-bc-types';
import { sign, verifyEnvelope, getPublicKey } from './signing';
import { joinPublicKey } from './utility';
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

/** Signs a statement with the two secrets; the signer's public key, joined, must be among the fields, where the contract expects it */
export function signContractStatement(statement: ContractStatement, privateKeyHex: string, mldsaSeedHex: string): SignedContractStatement {
    const publicKey = getPublicKey(privateKeyHex, mldsaSeedHex);
    if (!statement.fields.includes(joinPublicKey(publicKey))) {
        throw new Error('The signer public key must be one of the statement fields');
    }
    const signature = sign(contractStatementHex(statement), privateKeyHex, mldsaSeedHex);
    return { kind: statement.kind, chainId: statement.chainId, cid: statement.cid, fields: [...statement.fields], signature: { publickey: publicKey, scheme: SCHEME_SECP256K1_MLDSA65, signature } };
}

/** True when the envelope verifies over the canonical string and its two keys, joined, are one of the fields */
export function verifyContractStatement(signed: SignedContractStatement): boolean {
    try {
        const envelope = signed.signature;
        if (!envelope || !signed.fields.includes(joinPublicKey(envelope.publickey))) {
            return false;
        }
        return verifyEnvelope(contractStatementHex(signed), envelope);
    } catch {
        return false;
    }
}

// ============================================================================
// The sale acceptance of the external payment contract
// Fields, in the contract's order: saleId, buyerAddress, buyerPublicKey, btcRefundAddress.
// buyerPublicKey is the buyer's two keys joined (joinPublicKey); the signed acceptance carries the envelope.
// Strict rule: buyerAddress is the address of the buyer's keys; the SDK derives it and never takes one.
// ============================================================================

export interface SaleAcceptanceFields {
    chainId: number;
    cid: string;
    saleId: string;
    btcRefundAddress: string;
}

function acceptanceStatement(acceptance: SignedSaleAcceptance | (SaleAcceptanceFields & { buyerAddress: string; buyerPublicKey: string })): ContractStatement {
    return {
        kind: SALE_ACCEPTANCE_KIND,
        chainId: acceptance.chainId,
        cid: acceptance.cid,
        fields: [acceptance.saleId, acceptance.buyerAddress, acceptance.buyerPublicKey, acceptance.btcRefundAddress]
    };
}

/** The buyer signs the acceptance of a sale with the two secrets of the SBRIT address the coins go to */
export function signSaleAcceptance(fields: SaleAcceptanceFields, privateKeyHex: string, mldsaSeedHex: string): SignedSaleAcceptance {
    const publicKey = getPublicKey(privateKeyHex, mldsaSeedHex);
    const buyerPublicKey = joinPublicKey(publicKey);
    const buyerAddress = createUserAddress(publicKey);
    const acceptance = { ...fields, buyerAddress, buyerPublicKey };
    const signed = signContractStatement(acceptanceStatement(acceptance), privateKeyHex, mldsaSeedHex);
    return { chainId: fields.chainId, cid: fields.cid, saleId: fields.saleId, buyerAddress, buyerPublicKey, btcRefundAddress: fields.btcRefundAddress, signature: signed.signature };
}

/**
 * The seller's wallet checks an imported acceptance before submitting it: the envelope verifies over the contract
 * string, its two keys, joined, are buyerPublicKey, and the credited address is the address of those keys.
 */
export function verifySaleAcceptance(acceptance: SignedSaleAcceptance): boolean {
    try {
        const envelope = acceptance.signature;
        if (!envelope || joinPublicKey(envelope.publickey) !== acceptance.buyerPublicKey) {
            return false;
        }
        if (createUserAddress(envelope.publickey) !== acceptance.buyerAddress) {
            return false;
        }
        return verifyContractStatement({ ...acceptanceStatement(acceptance), signature: envelope });
    } catch {
        return false;
    }
}

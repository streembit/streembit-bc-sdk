/**
 * Signing and verifying, for every signature scheme.
 *
 * The SDK holds no signature algorithm. A scheme is chosen by its name, and the crypto package
 * streembit-bc-crypto gives the provider of that name (getCrypto); a new scheme is added there and nowhere
 * here. The node, the CLI and the wallets call these functions and never the crypto package.
 *
 * The shapes are those a transaction, a block and the state carry (streembit-bc-types):
 *   SignerPublicKey    { keysource, publickey, scheme }: a public key
 *   TxSignParam        a SignerPublicKey with its keysecret: a key pair
 *   SignatureEnvelope  a SignerPublicKey with signature and signaturesource: a signature and the key that made it
 * The crypto package knows none of them: it takes bytes and its own plain shapes, and these functions translate.
 *
 * Written forms. The entries of publickey and of signature, and keysecret, are Base32 as the crypto package
 * writes them (upper case, without padding); the data to sign is lower-case hex. Any other spelling is refused,
 * so a signed transaction has one written form. keysecret is the secret itself and its scheme is the field
 * beside it; the longer string a person keeps, which carries its scheme, is read and written in ./utility.
 *
 * Every signature is made and verified with the context SIGNATURE_CONTEXT_TEXT; a scheme that takes no context
 * ignores it.
 *
 * A key or a signature that an envelope does not carry itself (keysource 'location', signaturesource 'hash')
 * has to be resolved by the caller before it comes here: verify throws for such an envelope.
 */

import { getCrypto, hexToBytes, utf8ToBytes } from 'streembit-bc-crypto';
import type { PublicKey } from 'streembit-bc-crypto';
import { SIGNATURE_CONTEXT_TEXT } from 'streembit-bc-types';
import type { SignatureScheme, SignerPublicKey, TxSignParam, SignatureEnvelope } from 'streembit-bc-types';

const CONTEXT = utf8ToBytes(SIGNATURE_CONTEXT_TEXT);

/** The public key in the crypto package's shape; throws when the key is not carried itself */
function carriedKey(key: SignerPublicKey): PublicKey {
    if (!key || key.keysource !== 'key') {
        throw new Error('The public key is not resolved: its keysource is not "key"');
    }
    return { publickey: key.publickey, scheme: key.scheme };
}

/** True when the scheme can be used here: the crypto package has a provider for it and the provider is implemented. Never throws. */
export function isSchemeImplemented(scheme: SignatureScheme): boolean {
    try {
        // a provider that is implemented answers; one whose functions are still to come, and an unknown scheme, throw
        getCrypto(scheme).isPublicKey({ publickey: [], scheme });
        return true;
    } catch {
        return false;
    }
}

/** A new random key pair of the scheme */
export function createKeyPair(scheme: SignatureScheme): TxSignParam {
    const pair = getCrypto(scheme).createKeyPair();
    return { keysecret: pair.keysecret, keysource: 'key', publickey: pair.publickey, scheme: pair.scheme };
}

/** The key pair that belongs to a secret of the scheme */
export function keyPairOf(keysecret: string, scheme: SignatureScheme): TxSignParam {
    const pair = getCrypto(scheme).keyPairOf({ keysecret, scheme });
    return { keysecret: pair.keysecret, keysource: 'key', publickey: pair.publickey, scheme: pair.scheme };
}

/**
 * Signs the data (hex) with the key pair and gives the signature envelope, its fields in the order they are
 * written everywhere: keysource, publickey, scheme, signature, signaturesource. The envelope carries the public
 * key of the pair as given; isKeyPair tells whether the secret belongs to it.
 */
export async function sign(dataHex: string, key: TxSignParam): Promise<SignatureEnvelope> {
    const publicKey = carriedKey(key);
    const signature = await getCrypto(key.scheme).sign(hexToBytes(dataHex), { keysecret: key.keysecret, scheme: key.scheme }, { context: CONTEXT });
    return { keysource: 'key', publickey: [...publicKey.publickey], scheme: key.scheme, signature: signature.signature, signaturesource: 'signature' };
}

/**
 * True when the envelope's signature verifies over the data (hex) with the envelope's public key, both in the
 * written form of the envelope's scheme. False for anything else, a scheme that is not implemented included.
 * Throws for an envelope that is not resolved: its key is a location or its signature a hash.
 */
export function verify(dataHex: string, envelope: SignatureEnvelope): boolean {
    if (!envelope) {
        return false;
    }
    if (envelope.keysource === 'location') {
        throw new Error('The signature envelope is not resolved: its public key is a location');
    }
    if (envelope.signaturesource === 'hash') {
        throw new Error('The signature envelope is not resolved: its signature is a hash');
    }
    if (envelope.keysource !== 'key' || envelope.signaturesource !== 'signature') {
        return false;
    }
    try {
        const provider = getCrypto(envelope.scheme);
        return provider.verify(hexToBytes(dataHex), { scheme: envelope.scheme, signature: envelope.signature }, { publickey: envelope.publickey, scheme: envelope.scheme }, { context: CONTEXT });
    } catch {
        return false;
    }
}

/** True when the key is carried itself and is well formed for its scheme. Never throws. */
export function isPublicKey(key: SignerPublicKey): boolean {
    try {
        return getCrypto(key.scheme).isPublicKey(carriedKey(key));
    } catch {
        return false;
    }
}

/** True when the secret of the key pair belongs to its public key. It does not sign. Never throws. */
export function isKeyPair(pair: TxSignParam): boolean {
    try {
        const key = carriedKey(pair);
        return getCrypto(pair.scheme).isKeyPair({ keysecret: pair.keysecret, publickey: key.publickey, scheme: key.scheme });
    } catch {
        return false;
    }
}

/** The bytes of the public key, as its scheme defines them; an address is hashed from them. Throws when the key is not well formed. */
export function publicKeyBytes(key: SignerPublicKey): Uint8Array {
    return getCrypto(key.scheme).publicKeyBytes(carriedKey(key));
}

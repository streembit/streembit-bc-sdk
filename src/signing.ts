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
 * Which schemes sign and verify. A protocol version accepts the schemes CHAIN_SCHEMES of streembit-bc-types lists
 * for it, and a scheme outside that list signs nothing and verifies nothing, whatever is implemented. No caller
 * gives a version, and none is given to a caller. sign and verify here take it from the network of the program,
 * stated once at its start with configureNetwork (NETWORK_VERSION of streembit-bc-types gives the version of a
 * network), and so do the transaction builders; a transaction that exists is signed and validated by the version
 * it carries, and a block by the version of its header.
 * createKeyPair, keyPairOf, isKeyPair, isPublicKey and publicKeyBytes make no signature and apply no such rule.
 *
 * A key or a signature that an envelope does not carry itself (keysource 'location', signaturesource 'hash')
 * has to be resolved by the caller before it comes here: verify throws for such an envelope.
 */

import { getCrypto } from 'streembit-bc-crypto';
import type { NetworkName, SignatureScheme, SignerPublicKey, TxSignParam, SignatureEnvelope } from 'streembit-bc-types';
import { carriedKey, signForVersion, verifyForVersion, stateNetwork, statedNetwork, statedVersion, statedChainId } from './versioned';

/**
 * Registers the network of this program, once, at its start: mainnet, testnet or devnet. It is the one thing a
 * program states about the chain. Transactions are built, and data is signed and verified, for that network from
 * then on: its protocol version is NETWORK_VERSION of streembit-bc-types, the schemes the version accepts are
 * CHAIN_SCHEMES and its chain ids are NETWORK_CHAIN_IDS.
 *
 * A network can have more than one chain, so that developers and testers can run a second one. chainId names the
 * chain; when it is left out the chain is the first of the network's list, which is what a user on mainnet and
 * every program that names none gets. Throws for a name that is not one of NETWORKS and for a chain id that is
 * not one of the network's: nothing is registered then, and a program that is not registered builds, signs and
 * verifies nothing.
 */
export function configureNetwork(name: NetworkName, chainId?: number): void {
    stateNetwork(name, chainId);
}

/** The chain id registered with configureNetwork; 0 while no network is registered. */
export function configuredChainId(): number {
    return statedNetwork() ? statedChainId() : 0;
}

/** The network stated with configureNetwork; an empty string while none is stated. */
export function configuredNetwork(): NetworkName | '' {
    return statedNetwork();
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
 * key of the pair as given; isKeyPair tells whether the secret belongs to it. Throws while no network is stated,
 * and for a scheme the protocol version of the stated network does not accept.
 */
export async function sign(dataHex: string, key: TxSignParam): Promise<SignatureEnvelope> {
    return signForVersion(dataHex, key, statedVersion());
}

/**
 * True when the envelope's signature verifies over the data (hex) with the envelope's public key, both in the
 * written form of the envelope's scheme, and the protocol version of the stated network accepts the scheme. False
 * for anything else, a scheme that is not implemented or not accepted included. Throws while no network is stated,
 * and for an envelope that is not resolved: its key is a location or its signature a hash.
 */
export function verify(dataHex: string, envelope: SignatureEnvelope): boolean {
    return verifyForVersion(dataHex, envelope, statedVersion());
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

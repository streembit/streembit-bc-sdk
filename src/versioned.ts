/**
 * Signing and verifying for a protocol version: the one place where the SDK applies the rule of which signature
 * schemes a protocol version accepts, and the one place that holds what the program registered: its network and
 * the chain id of that network. Internal: not exported by index.ts. No function a caller of the SDK uses takes a
 * version or a chain id for what it builds; both follow from the registration, by the tables of
 * streembit-bc-types (NETWORK_VERSION, NETWORK_CHAIN_IDS). The callers here are the modules that know a version:
 *   ./signing      the version of the stated network, for sign and verify
 *   ./transaction  the version of the stated network for a transaction being built; the version a transaction
 *                  carries when it is signed or validated
 *   ./block        the version the block header carries
 *   ./statement    the stated network, required before a statement is verified
 *   ./walletfile   the version of the network a wallet file is created for
 *
 * The rule is the table of streembit-bc-types: CHAIN_SCHEMES lists the schemes of each protocol version. A scheme
 * that is not in the list of the version signs nothing and verifies nothing here, whatever the crypto package
 * implements. A version without a list accepts no scheme.
 */

import { getCrypto, hexToBytes, utf8ToBytes } from 'streembit-bc-crypto';
import type { PublicKey } from 'streembit-bc-crypto';
import { CHAIN_SCHEMES, NETWORKS, NETWORK_CHAIN_IDS, NETWORK_VERSION, SIGNATURE_CONTEXT_TEXT } from 'streembit-bc-types';
import type { NetworkName, SignatureScheme, SignerPublicKey, TxSignParam, SignatureEnvelope } from 'streembit-bc-types';

const CONTEXT = utf8ToBytes(SIGNATURE_CONTEXT_TEXT);

/** The network of this program, registered with configureNetwork of ./signing; empty while none is registered */
let network: NetworkName | '' = '';
/** The chain id of this program, one of the chain ids of its network; 0 while no network is registered */
let chainId = 0;

const NOT_REGISTERED = 'The network is required: state it once with configureNetwork. Nothing is built, signed or verified for an unknown network.';

/** True when the name is one of NETWORKS */
export function isNetworkName(name: unknown): name is NetworkName {
    return typeof name === 'string' && (NETWORKS as readonly string[]).includes(name);
}

/** The text of the refusal of a name that is not a network, the same wherever it is given */
export function unknownNetworkText(name: unknown): string {
    return `Unknown network "${String(name)}": the networks are ${NETWORKS.join(', ')}`;
}

/**
 * Registers the network of this program and its chain id. The chain ids of a network are NETWORK_CHAIN_IDS of
 * streembit-bc-types; the first is the one of a program that names none. Throws for a name that is not one of
 * NETWORKS and for a chain id that is not one of the network's, and registers nothing then.
 */
export function stateNetwork(name: NetworkName, id?: number): void {
    if (!isNetworkName(name)) {
        throw new Error(unknownNetworkText(name));
    }
    const ids = NETWORK_CHAIN_IDS[name];
    if (id !== undefined && !ids.includes(id)) {
        throw new Error(`Unknown chain id "${String(id)}" of ${name}: the chain ids of ${name} are ${ids.join(', ')}`);
    }
    network = name;
    chainId = id === undefined ? ids[0] : id;
}

/** The stated network; an empty string while none is stated */
export function statedNetwork(): NetworkName | '' {
    return network;
}

/** The protocol version of the stated network; throws while no network is stated */
export function statedVersion(): number {
    if (!network) {
        throw new Error(NOT_REGISTERED);
    }
    return NETWORK_VERSION[network];
}

/** The registered chain id; throws while no network is stated */
export function statedChainId(): number {
    if (!network) {
        throw new Error(NOT_REGISTERED);
    }
    return chainId;
}

/** The registered network; throws while no network is stated */
export function requireStatedNetwork(): NetworkName {
    if (!network) {
        throw new Error(NOT_REGISTERED);
    }
    return network;
}

/** The public key in the crypto package's shape; throws when the key is not carried itself */
export function carriedKey(key: SignerPublicKey): PublicKey {
    if (!key || key.keysource !== 'key') {
        throw new Error('The public key is not resolved: its keysource is not "key"');
    }
    return { publickey: key.publickey, scheme: key.scheme };
}

/** True when the protocol version accepts the scheme: CHAIN_SCHEMES of streembit-bc-types lists it for that version. Never throws. */
export function isSchemeAccepted(scheme: SignatureScheme, version: number): boolean {
    const accepted = typeof version === 'number' && Object.hasOwn(CHAIN_SCHEMES, version) ? CHAIN_SCHEMES[version] : undefined;
    return Array.isArray(accepted) && accepted.includes(scheme);
}

/** The text of a refusal by the rule, the same wherever it is given */
export function notAcceptedText(scheme: unknown, version: unknown): string {
    return `The signature scheme "${String(scheme)}" is not accepted by protocol version ${String(version)}`;
}

/**
 * Signs the data (hex) with the key pair for a protocol version and gives the signature envelope, its fields in the
 * order they are written everywhere: keysource, publickey, scheme, signature, signaturesource. Throws for a key that
 * is not carried itself, for a scheme that is not implemented and for a scheme the version does not accept.
 */
export async function signForVersion(dataHex: string, key: TxSignParam, version: number): Promise<SignatureEnvelope> {
    const publicKey = carriedKey(key);
    const provider = getCrypto(key.scheme);
    if (!isSchemeAccepted(key.scheme, version)) {
        throw new Error(notAcceptedText(key.scheme, version));
    }
    const signature = await provider.sign(hexToBytes(dataHex), { keysecret: key.keysecret, scheme: key.scheme }, { context: CONTEXT });
    return { keysource: 'key', publickey: [...publicKey.publickey], scheme: key.scheme, signature: signature.signature, signaturesource: 'signature' };
}

/**
 * True when the protocol version accepts the envelope's scheme and the envelope's signature verifies over the data
 * (hex) with the envelope's public key, both in the written form of the scheme. False for anything else, a scheme
 * that is not implemented or not accepted included. Throws for an envelope that is not resolved: its key is a
 * location or its signature a hash.
 */
export function verifyForVersion(dataHex: string, envelope: SignatureEnvelope, version: number): boolean {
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
    if (!isSchemeAccepted(envelope.scheme, version)) {
        return false;
    }
    try {
        const provider = getCrypto(envelope.scheme);
        return provider.verify(hexToBytes(dataHex), { scheme: envelope.scheme, signature: envelope.signature }, { publickey: envelope.publickey, scheme: envelope.scheme }, { context: CONTEXT });
    } catch {
        return false;
    }
}

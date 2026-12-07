/**
 * Utility functions: the forms in which a key is written and compared outside the signing operations.
 *
 * A person handles a key as one string: where a key is typed, printed or kept in a file (an environment
 * variable, a command line, a configuration file, a field of a contract statement). The string is written and
 * read by the crypto package streembit-bc-crypto: Base32 of the fields kind, format version, scheme name, key
 * and checksum. It carries its scheme, so nothing has to be stated beside it; a public key string begins with
 * 'P' and a secret string with 'S'; a string that is cut off or changed is refused.
 *
 * Two strings hold a secret, and they are not the same:
 *   keysecret            the secret itself in Base32, a field of a key pair, its scheme the field beside it. This
 *                        is what the software keeps and what sign takes.
 *   the secret string    the longer string a person keeps, which carries its scheme. encodeSecret writes it and
 *                        decodeSecret reads it, once, where the string comes in.
 *
 * samePublicKey compares two stored keys.
 */

import { encodePublicKey as encodeKey, decodePublicKey as decodeKey, encodeSecret as encodeKeySecret, decodeSecret as decodeKeySecret } from 'streembit-bc-crypto';
import type { SignerPublicKey, TxSignParam } from 'streembit-bc-types';

/** The public key as the one string a person handles; it begins with 'P'. Throws when the key is not carried itself or not well formed. */
export function encodePublicKey(key: SignerPublicKey): string {
    if (!key || key.keysource !== 'key') {
        throw new Error('The public key is not resolved: its keysource is not "key"');
    }
    return encodeKey({ publickey: key.publickey, scheme: key.scheme });
}

/** The public key of its string. Throws when the string is not a public key string, is cut off or changed, or its scheme is not implemented. */
export function decodePublicKey(text: string): SignerPublicKey {
    const key = decodeKey(text);
    return { keysource: 'key', publickey: key.publickey, scheme: key.scheme };
}

/** The secret of a key pair as the one string a person keeps; it begins with 'S' */
export function encodeSecret(secret: Pick<TxSignParam, 'keysecret' | 'scheme'>): string {
    return encodeKeySecret({ keysecret: secret.keysecret, scheme: secret.scheme });
}

/** The keysecret and the scheme of a secret string; keyPairOf gives the key pair. Throws when the string is not a secret string, is cut off or changed, or its scheme is not implemented. */
export function decodeSecret(text: string): Pick<TxSignParam, 'keysecret' | 'scheme'> {
    const secret = decodeKeySecret(text);
    return { keysecret: secret.keysecret, scheme: secret.scheme };
}

/** True when two public keys are the same key: the same keysource, the same scheme and equal publickey lists. */
export function samePublicKey(a: SignerPublicKey, b: SignerPublicKey): boolean {
    if (!a || !b || a.keysource !== b.keysource || a.scheme !== b.scheme || !Array.isArray(a.publickey) || !Array.isArray(b.publickey) || a.publickey.length !== b.publickey.length) {
        return false;
    }
    return a.publickey.every((entry, index) => entry === b.publickey[index]);
}

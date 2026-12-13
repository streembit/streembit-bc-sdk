/**
 * Wallet file metadata: which addresses a wallet has handed out and their labels. Pure functions over the
 * metadata object of wallet.json; the wallet that owns the file decides how the file is stored.
 *
 * Nothing here hands out an address or opens an account. That needs a read of the chain, so it is done by
 * addWalletAccount and nextWalletAddress of the API client, which record the result in the metadata.
 */

export interface WalletMetadata {
    /** what the sealed payload holds; written by createWalletFile, never read by the node */
    kind?: 'mnemonic';
    lastUsedAccount?: number;
    /** highest address index handed out, per account index */
    lastUsedAddress?: { [accountIndex: number]: number };
    addressLabels?: { [address: string]: string };
}

export interface KnownAddressIndex {
    accountIndex: number;
    addressIndex: number;
}

/** Address lookup searches past the last tracked index by this many addresses (BIP44 gap limit). */
export const ADDRESS_GAP_LIMIT = 20;

/**
 * Account indexes tracked in the metadata, account 0 always among them: its index 0 is the wallet's own address,
 * handed out from the start, also when the first address handed out later is of another account.
 */
export function trackedAccounts(metadata: WalletMetadata | undefined): number[] {
    const accounts = new Set<number>([0, ...Object.keys(metadata?.lastUsedAddress || {}).map(Number)]);
    return Array.from(accounts).sort((a, b) => a - b);
}

/** Highest address index handed out for an account, or -1 when none. */
export function lastUsedIndex(metadata: WalletMetadata | undefined, accountIndex: number): number {
    const value = metadata?.lastUsedAddress?.[accountIndex];
    return Number.isInteger(value) && (value as number) >= 0 ? (value as number) : -1;
}

/** All (account, index) pairs handed out so far, account 0 index 0 included. */
export function knownAddressIndexes(metadata: WalletMetadata | undefined): KnownAddressIndex[] {
    const result: KnownAddressIndex[] = [];
    for (const accountIndex of trackedAccounts(metadata)) {
        const highest = Math.max(0, lastUsedIndex(metadata, accountIndex));
        for (let addressIndex = 0; addressIndex <= highest; addressIndex++) {
            result.push({ accountIndex, addressIndex });
        }
    }
    return result;
}

/** Last index an address search should visit for an account: the last tracked index plus the gap limit. */
export function addressSearchBound(metadata: WalletMetadata | undefined, accountIndex: number): number {
    return Math.max(0, lastUsedIndex(metadata, accountIndex)) + ADDRESS_GAP_LIMIT;
}

/**
 * Metadata with a label set or, when the label is empty, removed. A label is a note on an address and nothing
 * else: it does not hand the address out, so the tracked range stays as it is.
 */
export function withAddressLabel(metadata: WalletMetadata | undefined, address: string, label?: string): WalletMetadata {
    const updated: WalletMetadata = { ...(metadata || {}) };

    const labels = { ...(metadata?.addressLabels || {}) };
    const trimmed = label?.trim();
    if (trimmed) {
        labels[address] = trimmed;
    } else {
        delete labels[address];
    }
    if (Object.keys(labels).length > 0) {
        updated.addressLabels = labels;
    } else {
        delete updated.addressLabels;
    }

    return updated;
}

export function addressLabel(metadata: WalletMetadata | undefined, address: string): string | undefined {
    return metadata?.addressLabels?.[address];
}

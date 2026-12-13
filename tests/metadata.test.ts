import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import * as M from '../src/metadata';

describe('wallet metadata', () => {
    it('an empty metadata tracks account 0 index 0 only', () => {
        assert.deepEqual(M.trackedAccounts(undefined), [0]);
        assert.deepEqual(M.trackedAccounts({}), [0]);
        assert.equal(M.lastUsedIndex({}, 0), -1);
        assert.deepEqual(M.knownAddressIndexes({}), [{ accountIndex: 0, addressIndex: 0 }]);
        assert.equal(M.addressSearchBound({}, 0), M.ADDRESS_GAP_LIMIT);
    });

    it('reads the handed-out addresses of the opened accounts from the metadata', () => {
        const metadata: M.WalletMetadata = { lastUsedAddress: { 0: 2, 1: 0 } };
        assert.deepEqual(M.trackedAccounts(metadata), [0, 1]);
        assert.equal(M.lastUsedIndex(metadata, 0), 2);
        assert.equal(M.lastUsedIndex(metadata, 2), -1);
        assert.deepEqual(M.knownAddressIndexes(metadata), [
            { accountIndex: 0, addressIndex: 0 },
            { accountIndex: 0, addressIndex: 1 },
            { accountIndex: 0, addressIndex: 2 },
            { accountIndex: 1, addressIndex: 0 }
        ]);
        assert.equal(M.addressSearchBound(metadata, 0), 2 + M.ADDRESS_GAP_LIMIT);
        assert.equal(M.addressSearchBound(metadata, 1), M.ADDRESS_GAP_LIMIT);
    });

    it('keeps account 0 address 0 when the metadata tracks another account only', () => {
        const metadata: M.WalletMetadata = { lastUsedAddress: { 1: 0 } };
        assert.deepEqual(M.trackedAccounts(metadata), [0, 1], 'account 0 is always tracked');
        assert.deepEqual(M.knownAddressIndexes(metadata), [{ accountIndex: 0, addressIndex: 0 }, { accountIndex: 1, addressIndex: 0 }]);
        assert.equal(M.addressSearchBound(metadata, 0), M.ADDRESS_GAP_LIMIT);
    });

    it('hands out no address and opens no account: that is addWalletAccount and nextWalletAddress of the API client', () => {
        assert.equal((M as Record<string, unknown>).withNextAddress, undefined);
        assert.equal(M.withAddressLabel.length, 3);
    });

    it('sets, reads and removes labels and leaves the tracked range as it is', () => {
        const labelled = M.withAddressLabel(undefined, 'SAddress', '  fromAlice  ');
        assert.equal(M.addressLabel(labelled, 'SAddress'), 'fromAlice');
        assert.equal(labelled.lastUsedAddress, undefined);
        const tracked = M.withAddressLabel({ lastUsedAddress: { 0: 4 } }, 'SAddress', 'fromBob');
        assert.deepEqual(tracked, { lastUsedAddress: { 0: 4 }, addressLabels: { SAddress: 'fromBob' } });
        const cleared = M.withAddressLabel(tracked, 'SAddress', '');
        assert.equal(M.addressLabel(cleared, 'SAddress'), undefined);
        assert.equal(cleared.addressLabels, undefined);
        assert.deepEqual(cleared.lastUsedAddress, { 0: 4 });
        const none = M.withAddressLabel({}, 'SAddress');
        assert.deepEqual(none, {});
    });

    it('does not mutate its input', () => {
        const input: M.WalletMetadata = { lastUsedAddress: { 0: 1 }, addressLabels: { SAddress: 'x' } };
        const snapshot = JSON.stringify(input);
        M.withAddressLabel(input, 'SAddress', '');
        assert.equal(JSON.stringify(input), snapshot);
    });
});

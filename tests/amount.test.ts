/**
 * Amount arithmetic on decimal strings (src/amount.ts): the functions a client adds, compares and prints amounts
 * with. The rule of this file: an amount goes in and comes out as a plain decimal string, the calculation is exact,
 * and everything that is not a plain decimal is refused.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { SBRIT_FEE_AMOUNT, MINT_MAX_SUPPLY } from 'streembit-bc-types';
import {
    SBRIT_DECIMALS, isAmount, addAmounts, subtractAmounts, sumAmounts, negateAmount, multiplyAmount, divideAmount, compareAmounts,
    isZeroAmount, isNegativeAmount, minAmount, maxAmount, formatAmount, amountWithFee, balanceCovers, balanceShortfallText, feeShortfallText
} from '../src/index';

/** One smallest unit of SBRIT */
const UNIT = '0.00000001';

describe('amount arithmetic', () => {
    it('SBRIT has eight decimals and the fee is 0.01', () => {
        assert.equal(SBRIT_DECIMALS, 8);
        assert.equal(SBRIT_FEE_AMOUNT, '0.01');
    });

    describe('isAmount', () => {
        it('is true for a plain decimal with at most eight decimals', () => {
            for (const text of ['0', '1', '-1', '1.5', '0.00000001', '-0.01', '10000000', '9999999.99999999', '007', '1.50']) {
                assert.equal(isAmount(text), true, text);
            }
        });

        it('is false for more than eight decimals, where trailing zeros count', () => {
            assert.equal(isAmount('0.000000001'), false);
            assert.equal(isAmount('1.123456789'), false);
            assert.equal(isAmount('1.000000000'), false);
        });

        it('takes another number of decimals', () => {
            assert.equal(isAmount('1.5', 0), false);
            assert.equal(isAmount('1', 0), true);
            assert.equal(isAmount('1.123', 2), false);
            assert.equal(isAmount('1.123456789', 9), true);
        });

        it('is false, and never throws, for what is not a plain decimal', () => {
            for (const text of ['', ' ', ' 1', '1 ', '1.', '.5', '+1', '1e5', '1e-8', '0x10', 'NaN', 'Infinity', '1,5', '1.2.3', 'abc']) {
                assert.equal(isAmount(text), false, JSON.stringify(text));
            }
            for (const value of [1, null, undefined, 1n, {}, ['1']]) {
                assert.equal(isAmount(value as unknown as string), false);
            }
        });
    });

    describe('addAmounts', () => {
        it('adds exactly, where binary floating point does not', () => {
            assert.equal(addAmounts('0.1', '0.2'), '0.3');
            assert.equal(0.1 + 0.2 === 0.3, false);
        });

        it('gives no trailing zeros and no point without decimals', () => {
            assert.equal(addAmounts('1.5', '2.5'), '4');
            assert.equal(addAmounts('1.10', '0.20'), '1.3');
            assert.equal(addAmounts('1.000', '0'), '1');
        });

        it('keeps the smallest unit as a plain decimal, never with an exponent', () => {
            assert.equal(addAmounts(UNIT, '0'), '0.00000001');
            assert.equal(addAmounts(UNIT, '0.00000002'), '0.00000003');
            assert.equal(addAmounts('0.00000009', UNIT), '0.0000001');
        });

        it('adds negative amounts and gives zero as 0', () => {
            assert.equal(addAmounts('-1.51', '0.01'), '-1.5');
            assert.equal(addAmounts('-0.5', '0.5'), '0');
            assert.equal(addAmounts('-0', '0'), '0');
        });

        it('is exact at the maximum supply with eight decimals', () => {
            assert.equal(MINT_MAX_SUPPLY, '10000000');
            assert.equal(addAmounts('9999999.99999999', UNIT), '10000000');
            assert.equal(addAmounts('10000000', UNIT), '10000000.00000001');
            assert.equal(addAmounts('123456789012345678.12345678', UNIT), '123456789012345678.12345679');
        });
    });

    describe('subtractAmounts', () => {
        it('subtracts exactly', () => {
            assert.equal(subtractAmounts('0.3', '0.1'), '0.2');
            assert.equal(subtractAmounts('10000000', UNIT), '9999999.99999999');
            assert.equal(subtractAmounts('1', '1.00'), '0');
        });

        it('goes below zero', () => {
            assert.equal(subtractAmounts('1', '1.01'), '-0.01');
            assert.equal(subtractAmounts('-1', '-1.5'), '0.5');
        });
    });

    describe('sumAmounts', () => {
        it('sums a list', () => {
            assert.equal(sumAmounts(['0.1', '0.2', '0.3']), '0.6');
            assert.equal(sumAmounts(['142.5', '142.5', '0.01']), '285.01');
            assert.equal(sumAmounts(['5']), '5');
        });

        it('gives 0 for an empty list', () => {
            assert.equal(sumAmounts([]), '0');
        });

        it('sums ten thousand smallest units without drift', () => {
            assert.equal(sumAmounts(new Array<string>(10000).fill(UNIT)), '0.0001');
        });

        it('refuses a list with one amount that is not a decimal, and what is not a list', () => {
            assert.throws(() => sumAmounts(['1', 'x']), /Not a decimal amount: x/);
            assert.throws(() => sumAmounts('1' as unknown as string[]), /must be a list/);
        });
    });

    describe('negateAmount', () => {
        it('changes the sign', () => {
            assert.equal(negateAmount('0.01'), '-0.01');
            assert.equal(negateAmount('-1.50'), '1.5');
        });

        it('leaves zero as 0', () => {
            assert.equal(negateAmount('0'), '0');
            assert.equal(negateAmount('0.00'), '0');
        });
    });

    describe('multiplyAmount', () => {
        it('multiplies exactly', () => {
            assert.equal(multiplyAmount('1000', '0.05'), '50');
            assert.equal(multiplyAmount('0.1', '3'), '0.3');
            assert.equal(multiplyAmount('2.5', '-2'), '-5');
            assert.equal(multiplyAmount('7', '0'), '0');
        });

        it('cuts what is beyond the eighth decimal and never rounds up', () => {
            assert.equal(multiplyAmount(UNIT, '0.5'), '0');
            assert.equal(multiplyAmount('0.00000003', '0.5'), '0.00000001');
            assert.equal(multiplyAmount('1.99999999', '1.99999999'), '3.99999996');
            assert.equal(multiplyAmount('-0.00000003', '0.5'), '-0.00000001');
        });
    });

    describe('divideAmount', () => {
        it('divides exactly when the result has at most eight decimals', () => {
            assert.equal(divideAmount('1', '8'), '0.125');
            assert.equal(divideAmount('1000', '20'), '50');
            assert.equal(divideAmount('-1', '4'), '-0.25');
        });

        it('cuts what is beyond the eighth decimal and never rounds up', () => {
            assert.equal(divideAmount('1', '3'), '0.33333333');
            assert.equal(divideAmount('2', '3'), '0.66666666');
            assert.equal(divideAmount('-2', '3'), '-0.66666666');
            assert.equal(divideAmount(UNIT, '2'), '0');
        });

        it('the parts of a division never add up to more than the whole', () => {
            const share = divideAmount('100', '7');
            assert.equal(share, '14.28571428');
            assert.equal(compareAmounts(multiplyAmount(share, '7'), '100'), -1);
        });

        it('refuses a division by zero', () => {
            assert.throws(() => divideAmount('1', '0'), /cannot be divided by zero/);
            assert.throws(() => divideAmount('1', '0.00'), /cannot be divided by zero/);
        });
    });

    describe('compareAmounts', () => {
        it('gives -1, 0 and 1', () => {
            assert.equal(compareAmounts('1', '2'), -1);
            assert.equal(compareAmounts('2', '1'), 1);
            assert.equal(compareAmounts('1', '1'), 0);
        });

        it('compares the value and not the text', () => {
            assert.equal(compareAmounts('1', '1.0'), 0);
            assert.equal(compareAmounts('0', '-0.00'), 0);
            assert.equal(compareAmounts('10', '9'), 1);
            assert.equal(compareAmounts('0.1', '0.09'), 1);
            assert.equal(compareAmounts('-2', '-1'), -1);
        });

        it('tells one smallest unit apart', () => {
            assert.equal(compareAmounts('1.00000001', '1'), 1);
            assert.equal(compareAmounts('9999999.99999999', '10000000'), -1);
        });
    });

    describe('isZeroAmount and isNegativeAmount', () => {
        it('know zero however it is written', () => {
            for (const zero of ['0', '0.0', '0.00000000', '-0', '-0.00']) {
                assert.equal(isZeroAmount(zero), true, zero);
                assert.equal(isNegativeAmount(zero), false, zero);
            }
        });

        it('know the sign of an amount', () => {
            assert.equal(isZeroAmount(UNIT), false);
            assert.equal(isNegativeAmount(UNIT), false);
            assert.equal(isNegativeAmount('-0.00000001'), true);
            assert.equal(isZeroAmount('-0.00000001'), false);
        });
    });

    describe('minAmount and maxAmount', () => {
        it('give the lower and the higher amount', () => {
            assert.equal(minAmount('1.5', '1.50000001'), '1.5');
            assert.equal(maxAmount('1.5', '1.50000001'), '1.50000001');
            assert.equal(minAmount('-1', '0'), '-1');
            assert.equal(maxAmount('-1', '0'), '0');
        });

        it('give the amount without trailing zeros', () => {
            assert.equal(minAmount('2.50', '3'), '2.5');
            assert.equal(maxAmount('2.50', '2.5'), '2.5');
        });
    });

    describe('formatAmount', () => {
        it('prints eight decimals', () => {
            assert.equal(formatAmount('1.5'), '1.50000000');
            assert.equal(formatAmount('0'), '0.00000000');
            assert.equal(formatAmount(UNIT), '0.00000001');
            assert.equal(formatAmount('-0.01'), '-0.01000000');
            assert.equal(formatAmount('10000000'), '10000000.00000000');
        });

        it('prints the number of decimals asked for', () => {
            assert.equal(formatAmount('1.5', 2), '1.50');
            assert.equal(formatAmount('1.5', 0), '2');
            assert.equal(formatAmount('1.4', 0), '1');
        });

        it('rounds half up an amount with more decimals than asked for', () => {
            assert.equal(formatAmount('0.000000005'), '0.00000001');
            assert.equal(formatAmount('0.000000004'), '0.00000000');
            assert.equal(formatAmount('1.005', 2), '1.01');
        });

        it('prints no minus sign before a zero', () => {
            assert.equal(formatAmount('-0'), '0.00000000');
            assert.equal(formatAmount('-0.000000001'), '0.00000000');
            assert.equal(formatAmount('-0.4', 0), '0');
        });

        it('refuses a number of decimals that is not a whole number from 0 to 40', () => {
            for (const decimals of [-1, 1.5, 41, Number.NaN]) {
                assert.throws(() => formatAmount('1', decimals), /number of decimals/);
            }
        });
    });

    describe('amountWithFee and balanceCovers', () => {
        it('adds the fee of a transaction', () => {
            assert.equal(amountWithFee('1.5'), '1.51');
            assert.equal(amountWithFee('0'), '0.01');
            assert.equal(amountWithFee('0.99'), '1');
        });

        it('the balance covers the amount plus the fee exactly, and one unit more', () => {
            assert.equal(balanceCovers('1.51', '1.5'), true);
            assert.equal(balanceCovers('1.51000001', '1.5'), true);
            assert.equal(balanceCovers('1.510', '1.50'), true);
        });

        it('the balance does not cover one unit less than the amount plus the fee', () => {
            assert.equal(balanceCovers('1.50999999', '1.5'), false);
            assert.equal(balanceCovers('1.5', '1.5'), false);
            assert.equal(balanceCovers('0', '0'), false);
        });

        it('a call of amount zero needs the fee alone', () => {
            assert.equal(balanceCovers('0.01', '0'), true);
            assert.equal(balanceCovers('0.00999999', '0'), false);
        });
    });

    describe('balanceShortfallText', () => {
        it('names the balance and the amount plus the fee', () => {
            assert.equal(balanceShortfallText('1.5', '1.5'), 'Balance 1.5 SBRIT is below the amount plus fee of 1.51 SBRIT');
            assert.equal(balanceShortfallText('0', '10'), 'Balance 0 SBRIT is below the amount plus fee of 10.01 SBRIT');
        });

        it('for a call of amount zero the fee alone is what the balance is below', () => {
            assert.equal(balanceShortfallText('0.00999999', '0'), 'Balance 0.00999999 SBRIT is below the amount plus fee of 0.01 SBRIT');
        });

        it('refuses an amount that is not a plain decimal', () => {
            assert.throws(() => balanceShortfallText('1', '1e2'), /Not a decimal amount: 1e2/);
        });
    });

    describe('feeShortfallText', () => {
        it('names the balance and the fee, for a transaction that moves no amount', () => {
            assert.equal(feeShortfallText('0.00999999'), 'Balance 0.00999999 SBRIT is below the fee of 0.01 SBRIT');
            assert.equal(feeShortfallText('0'), `Balance 0 SBRIT is below the fee of ${SBRIT_FEE_AMOUNT} SBRIT`);
        });

        it('is the sentence of the case balanceCovers answers false for with amount 0', () => {
            assert.equal(balanceCovers('0.00999999', '0'), false);
            assert.equal(balanceCovers('0.01', '0'), true);
        });

        it('refuses a balance that is not a plain decimal', () => {
            assert.throws(() => feeShortfallText('1e2'), /Not a decimal amount: 1e2/);
        });
    });

    describe('what is not a plain decimal is refused', () => {
        const refused = ['', ' ', ' 1', '1 ', '1.', '.5', '+1', '1e5', '1E5', '1e-8', '0x10', '0b11', 'NaN', 'Infinity', '-Infinity', '1,5', '1.2.3', '--1', '1_000', 'abc', '\u0661'];

        it('by every function, with the same error', () => {
            for (const text of refused) {
                const error = { message: `Not a decimal amount: ${text}` };
                assert.throws(() => addAmounts(text, '1'), error, JSON.stringify(text));
                assert.throws(() => addAmounts('1', text), error, JSON.stringify(text));
                assert.throws(() => subtractAmounts(text, '1'), error);
                assert.throws(() => sumAmounts([text]), error);
                assert.throws(() => negateAmount(text), error);
                assert.throws(() => multiplyAmount('1', text), error);
                assert.throws(() => divideAmount(text, '1'), error);
                assert.throws(() => compareAmounts('1', text), error);
                assert.throws(() => isZeroAmount(text), error);
                assert.throws(() => isNegativeAmount(text), error);
                assert.throws(() => minAmount(text, '1'), error);
                assert.throws(() => maxAmount('1', text), error);
                assert.throws(() => formatAmount(text), error);
                assert.throws(() => amountWithFee(text), error);
                assert.throws(() => balanceCovers('1', text), error);
            }
        });

        it('also a value that is not a string', () => {
            for (const value of [1, null, undefined, 1n, {}, ['1']]) {
                assert.throws(() => addAmounts(value as unknown as string, '1'), /Not a decimal amount/);
            }
        });
    });

    describe('the figures of the wallet and the CLI', () => {
        it('the sums of the wallet\'s own arithmetic on units of eight decimals', () => {
            assert.equal(addAmounts('1.5', '2.5'), '4');
            assert.equal(addAmounts('0.00000001', '0.00000002'), '0.00000003');
            assert.equal(addAmounts('1.10', '0.20'), '1.3');
            assert.equal(addAmounts('-1.51', '0'), '-1.51');
            assert.equal(addAmounts('-0.5', '0'), '-0.5');
            assert.equal(addAmounts('1.00000001', '0'), '1.00000001');
        });

        it('a history entry of the sender: the fee taken out of the change and shown beside it', () => {
            // the sender's balance change of a transfer of 1.5 is -1.51; the fee is 0.01
            const amount = addAmounts('-1.51', '0.01');
            assert.equal(amount, '-1.5');
            assert.equal(isNegativeAmount(amount), true);
            assert.equal(formatAmount(amount), '-1.50000000');
            assert.equal(formatAmount(negateAmount('0.01')), '-0.01000000');
        });

        it('a history entry of the sender\'s own change of a call of amount zero: the amount is zero', () => {
            const amount = addAmounts('-0.01', '0.01');
            assert.equal(isZeroAmount(amount), true);
            assert.equal(formatAmount(amount), '0.00000000');
        });
    });
});

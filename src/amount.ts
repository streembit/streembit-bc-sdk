/**
 * Amount arithmetic on decimal strings: the one place where a client adds, compares and prints amounts. An amount
 * is a plain decimal string, as a transaction and the read API carry it ('1.5', '0.00000001', '-0.01'); the
 * functions take such strings and give such strings, and nothing of the decimal library shows in them.
 *
 * The calculation is exact: it is done with the SDK's Dec (./decimal), which is configured as the node's decimal
 * service, so 0.1 + 0.2 is 0.3 and the smallest unit is written '0.00000001', never '1e-8'.
 *
 * What is accepted: an optional minus sign, digits, and optionally a point with digits after it. Everything else is
 * refused with one error, also what the decimal library itself would read: an exponent ('1e5'), another base
 * ('0x10'), 'NaN', 'Infinity', spaces, a plus sign, '1.' and '.5'.
 *
 * What is given: no exponent, no trailing zeros, no point without decimals, and zero always as '0'. formatAmount
 * gives a fixed number of decimals for printing.
 */

import { SBRIT_FEE_AMOUNT, AssetId } from 'streembit-bc-types';
import { Dec } from './decimal';

/** The number of decimal places of SBRIT: the smallest unit is 0.00000001 */
export const SBRIT_DECIMALS = 8;

const PLAIN_DECIMAL = /^-?\d+(\.\d+)?$/;

type DecValue = InstanceType<typeof Dec>;

/** The value of an amount string. Throws when the string is not a plain decimal. */
function read(amount: string): DecValue {
    if (typeof amount !== 'string' || !PLAIN_DECIMAL.test(amount)) {
        throw new Error(`Not a decimal amount: ${String(amount)}`);
    }
    return new Dec(amount);
}

/** The amount string of a value: zero is '0', also for a negative zero */
function write(value: DecValue): string {
    return value.isZero() ? '0' : value.toString();
}

/** The value cut to the decimals of SBRIT: what is beyond the eighth decimal is dropped, never rounded up */
function cut(value: DecValue): DecValue {
    return value.toDecimalPlaces(SBRIT_DECIMALS, Dec.ROUND_DOWN);
}

/**
 * True when the text is a plain decimal with at most the given number of decimals: the check of a text before it is
 * used as an amount. Never throws. '1.50' has two decimals: trailing zeros count, so '1.000000000' has nine.
 */
export function isAmount(text: string, decimals: number = SBRIT_DECIMALS): boolean {
    if (typeof text !== 'string' || !PLAIN_DECIMAL.test(text)) {
        return false;
    }
    const point = text.indexOf('.');
    return point === -1 || text.length - point - 1 <= decimals;
}

/** a + b */
export function addAmounts(a: string, b: string): string {
    return write(read(a).plus(read(b)));
}

/** a - b */
export function subtractAmounts(a: string, b: string): string {
    return write(read(a).minus(read(b)));
}

/** The sum of the amounts; '0' for an empty list */
export function sumAmounts(amounts: readonly string[]): string {
    if (!Array.isArray(amounts)) {
        throw new Error('The amounts to sum must be a list');
    }
    return write(amounts.reduce((total, amount) => total.plus(read(amount)), new Dec(0)));
}

/** The amount with the opposite sign; '0' stays '0' */
export function negateAmount(amount: string): string {
    return write(read(amount).negated());
}

/** amount x factor, cut to the eight decimals of SBRIT: what is beyond them is dropped, never rounded up */
export function multiplyAmount(amount: string, factor: string): string {
    return write(cut(read(amount).times(read(factor))));
}

/** amount / divisor, cut to the eight decimals of SBRIT: what is beyond them is dropped, never rounded up. Throws when the divisor is zero. */
export function divideAmount(amount: string, divisor: string): string {
    const by = read(divisor);
    if (by.isZero()) {
        throw new Error('An amount cannot be divided by zero');
    }
    return write(cut(read(amount).dividedBy(by)));
}

/** -1 when a is below b, 0 when they are the same amount ('1' and '1.0' are), 1 when a is above b */
export function compareAmounts(a: string, b: string): -1 | 0 | 1 {
    const result = read(a).comparedTo(read(b));
    return result < 0 ? -1 : result > 0 ? 1 : 0;
}

/** True when the amount is zero, however it is written ('0', '0.00', '-0') */
export function isZeroAmount(amount: string): boolean {
    return read(amount).isZero();
}

/** True when the amount is below zero; zero is not negative, also when written '-0' */
export function isNegativeAmount(amount: string): boolean {
    const value = read(amount);
    return !value.isZero() && value.isNegative();
}

/** The lower of the two amounts */
export function minAmount(a: string, b: string): string {
    const first = read(a);
    const second = read(b);
    return write(first.lessThanOrEqualTo(second) ? first : second);
}

/** The higher of the two amounts */
export function maxAmount(a: string, b: string): string {
    const first = read(a);
    const second = read(b);
    return write(first.greaterThanOrEqualTo(second) ? first : second);
}

/** The amount with a fixed number of decimals, for printing: '1.5' is '1.50000000'. An amount with more decimals than asked for is rounded half up. */
export function formatAmount(amount: string, decimals: number = SBRIT_DECIMALS): string {
    if (!Number.isInteger(decimals) || decimals < 0 || decimals > 40) {
        throw new Error(`The number of decimals must be a whole number from 0 to 40: ${String(decimals)}`);
    }
    const fixed = read(amount).toFixed(decimals);
    // a value that prints as zero carries no minus sign
    return /^-0(\.0+)?$/.test(fixed) ? fixed.slice(1) : fixed;
}

/** What a transfer of the amount takes from the sender: the amount plus the fee of a transaction, SBRIT_FEE_AMOUNT */
export function amountWithFee(amount: string): string {
    return addAmounts(amount, SBRIT_FEE_AMOUNT);
}

/** True when the balance is not below the amount plus the fee of a transaction */
export function balanceCovers(balance: string, amount: string): boolean {
    return compareAmounts(balance, amountWithFee(amount)) >= 0;
}

/** What a client tells a user whose balance does not cover the fee of a transaction that moves no amount, a contract call: the balance and the fee */
export function feeShortfallText(balance: string): string {
    read(balance);
    return `Balance ${balance} ${AssetId.SBRIT} is below the fee of ${SBRIT_FEE_AMOUNT} ${AssetId.SBRIT}`;
}

/** What a client tells a user whose balance does not cover a transaction: the balance, and the amount plus the fee it is below */
export function balanceShortfallText(balance: string, amount: string): string {
    return `Balance ${balance} ${AssetId.SBRIT} is below the amount plus fee of ${amountWithFee(amount)} ${AssetId.SBRIT}`;
}

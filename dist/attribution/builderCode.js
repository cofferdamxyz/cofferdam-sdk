// ERC-8021 transaction attribution: Base Builder Codes (workspace decision 0122).
//
// A builder code (Base's look like `bc_b7k3p9da`) names the app that sent a
// transaction. It travels as a suffix at the very end of the calldata; for an
// ERC-4337 account that is the UserOperation's `callData`, which Base's indexer
// reads from inside the EntryPoint's `handleOps`. Contracts ignore it: the
// ABI decoder never reads past the encoded arguments, so the account's tier
// policy and every call it makes see the same call as without it
// (base-contracts `test/builder-code-suffix.test.ts`).
//
// Schema 0, read backwards from the end:
//   codes (ASCII, comma-separated) ∥ codesLength (1 byte) ∥ schemaId 0x00 ∥ marker (16 bytes)
//
// The suffix is attribution and analytics only. It is public, it names the app
// and never the user, and nothing may be keyed on it: no payout, no split, no
// policy (Base: the on-chain code registry's payout address is unset).
/**
 * Cofferdam's own Base Builder Code (Base Dashboard project "Cofferdam"). Every
 * UserOperation `NativeAccountProvider` sends carries it after the app's own
 * codes, as the account's wallet code: an integrator's activity is attributed
 * to the integrator and to Cofferdam (workspace decision 0122, question 4).
 * Public: it is in every op's calldata.
 */
export const COFFERDAM_BUILDER_CODE = 'bc_yikbvhss';
/**
 * The codes an op carries: the app's own, in order and without repeats, then
 * `COFFERDAM_BUILDER_CODE` unless the app already named it.
 */
export function builderCodesWithCofferdam(appCodes) {
    const codes = [];
    for (const code of appCodes ?? [])
        if (!codes.includes(code))
            codes.push(code);
    if (!codes.includes(COFFERDAM_BUILDER_CODE))
        codes.push(COFFERDAM_BUILDER_CODE);
    return codes;
}
/** The 16-byte ERC-8021 marker that ends every attributed calldata. */
export const ERC8021_MARKER = '0x80218021802180218021802180218021';
const MARKER_HEX = ERC8021_MARKER.slice(2);
const MAX_CODES_BYTES = 255;
/** Thrown for a builder code that cannot be carried in schema 0. */
export class InvalidBuilderCodeError extends Error {
    constructor(message) {
        super(`[cofferdam-sdk] ${message}`);
        this.name = 'InvalidBuilderCodeError';
    }
}
/**
 * The schema 0 ERC-8021 suffix for `codes`, as `0x` hex. Each code must be
 * printable ASCII without a comma (the separator), and all of them together at
 * most 255 bytes. An empty list is refused: there is nothing to attribute.
 */
export function builderCodeSuffix(codes) {
    if (codes.length === 0)
        throw new InvalidBuilderCodeError('builderCodeSuffix: no builder code given.');
    for (const code of codes) {
        if (code.length === 0)
            throw new InvalidBuilderCodeError('builderCodeSuffix: an empty builder code.');
        if (!/^[\x21-\x7e]+$/.test(code) || code.includes(',')) {
            throw new InvalidBuilderCodeError(`builderCodeSuffix: "${code}" is not printable ASCII without commas or spaces.`);
        }
    }
    const joined = codes.join(',');
    if (joined.length > MAX_CODES_BYTES) {
        throw new InvalidBuilderCodeError(`builderCodeSuffix: the codes take ${joined.length} bytes; schema 0 carries at most 255.`);
    }
    let hex = '';
    for (let i = 0; i < joined.length; i++)
        hex += joined.charCodeAt(i).toString(16).padStart(2, '0');
    return `0x${hex}${joined.length.toString(16).padStart(2, '0')}00${MARKER_HEX}`;
}
/** `data` with `suffix` (from `builderCodeSuffix`) appended; `data` unchanged when there is none. */
export function withBuilderCodeSuffix(data, suffix) {
    if (!suffix)
        return data;
    return `${data}${suffix.slice(2)}`;
}
/**
 * The schema 0 builder codes at the end of `data`, or null when it carries no
 * ERC-8021 schema 0 suffix. For checks and tests: attribution is read by Base's
 * indexer, and nothing in Cofferdam acts on it.
 */
export function readBuilderCodes(data) {
    const hex = data.startsWith('0x') ? data.slice(2).toLowerCase() : data.toLowerCase();
    // marker (16) + schema id (1) + length (1)
    if (hex.length < (16 + 2) * 2 || !hex.endsWith(MARKER_HEX))
        return null;
    const end = hex.length - MARKER_HEX.length;
    if (hex.slice(end - 2, end) !== '00')
        return null;
    const length = parseInt(hex.slice(end - 4, end - 2), 16);
    const start = end - 4 - length * 2;
    if (start < 0)
        return null;
    const codesHex = hex.slice(start, end - 4);
    let joined = '';
    for (let i = 0; i < codesHex.length; i += 2)
        joined += String.fromCharCode(parseInt(codesHex.slice(i, i + 2), 16));
    return joined.length > 0 ? joined.split(',') : [];
}
//# sourceMappingURL=builderCode.js.map
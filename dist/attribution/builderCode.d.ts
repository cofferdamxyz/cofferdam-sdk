/**
 * Cofferdam's own Base Builder Code (Base Dashboard project "Cofferdam"). Every
 * UserOperation `NativeAccountProvider` sends carries it after the app's own
 * codes, as the account's wallet code: an integrator's activity is attributed
 * to the integrator and to Cofferdam (workspace decision 0122, question 4).
 * Public: it is in every op's calldata.
 */
export declare const COFFERDAM_BUILDER_CODE = "bc_yikbvhss";
/**
 * The codes an op carries: the app's own, in order and without repeats, then
 * `COFFERDAM_BUILDER_CODE` unless the app already named it.
 */
export declare function builderCodesWithCofferdam(appCodes: readonly string[] | undefined): string[];
/** The 16-byte ERC-8021 marker that ends every attributed calldata. */
export declare const ERC8021_MARKER = "0x80218021802180218021802180218021";
/** Thrown for a builder code that cannot be carried in schema 0. */
export declare class InvalidBuilderCodeError extends Error {
    constructor(message: string);
}
/**
 * The schema 0 ERC-8021 suffix for `codes`, as `0x` hex. Each code must be
 * printable ASCII without a comma (the separator), and all of them together at
 * most 255 bytes. An empty list is refused: there is nothing to attribute.
 */
export declare function builderCodeSuffix(codes: readonly string[]): string;
/** `data` with `suffix` (from `builderCodeSuffix`) appended; `data` unchanged when there is none. */
export declare function withBuilderCodeSuffix(data: string, suffix: string | null | undefined): string;
/**
 * The schema 0 builder codes at the end of `data`, or null when it carries no
 * ERC-8021 schema 0 suffix. For checks and tests: attribution is read by Base's
 * indexer, and nothing in Cofferdam acts on it.
 */
export declare function readBuilderCodes(data: string): string[] | null;
//# sourceMappingURL=builderCode.d.ts.map
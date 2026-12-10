// Copyright (c) 2026 Cofferdam Inc.
// SPDX-License-Identifier: Apache-2.0

// ERC-8021 schema 0 suffixes (workspace decision 0122), against the suffix
// Base's Builder Codes documentation prints for `bc_b7k3p9da`.

import { describe, expect, it } from 'vitest'
import {
  COFFERDAM_BUILDER_CODE,
  ERC8021_MARKER,
  InvalidBuilderCodeError,
  builderCodeSuffix,
  builderCodesWithCofferdam,
  readBuilderCodes,
  withBuilderCodeSuffix,
} from '../src/index.js'

describe('builderCodeSuffix', () => {
  it("matches Base's documented suffix", () => {
    expect(builderCodeSuffix(['bc_b7k3p9da'])).toBe('0x62635f62376b33703964610b0080218021802180218021802180218021')
    // Codes, then their length, then the schema id (read backwards). The
    // overview page's `sendCalls` sample puts the length first (`0x07` then
    // "baseapp"), which no reader of schema 0 decodes; ox agrees with this order.
    expect(builderCodeSuffix(['baseapp'])).toBe('0x626173656170700700' + ERC8021_MARKER.slice(2))
  })

  it('joins several codes with commas and ends with the marker', () => {
    const suffix = builderCodeSuffix(['bc_aaaaaaaa', 'bc_bbbbbbbb'])
    expect(suffix.endsWith(ERC8021_MARKER.slice(2))).toBe(true)
    expect(readBuilderCodes(suffix)).toEqual(['bc_aaaaaaaa', 'bc_bbbbbbbb'])
  })

  it('refuses what schema 0 cannot carry', () => {
    expect(() => builderCodeSuffix([])).toThrow(InvalidBuilderCodeError)
    expect(() => builderCodeSuffix([''])).toThrow(InvalidBuilderCodeError)
    expect(() => builderCodeSuffix(['a,b'])).toThrow(InvalidBuilderCodeError)
    expect(() => builderCodeSuffix(['has space'])).toThrow(InvalidBuilderCodeError)
    expect(() => builderCodeSuffix(['café'])).toThrow(InvalidBuilderCodeError)
    expect(() => builderCodeSuffix(['x'.repeat(256)])).toThrow(/at most 255/)
    expect(builderCodeSuffix(['x'.repeat(255)]).length).toBe(2 + (255 + 2 + 16) * 2)
  })
})

describe('withBuilderCodeSuffix and readBuilderCodes', () => {
  it('appends after the calldata and reads the codes back', () => {
    const suffix = builderCodeSuffix(['bc_b7k3p9da'])
    const data = withBuilderCodeSuffix('0xdeadbeef', suffix)
    expect(data).toBe('0xdeadbeef' + suffix.slice(2))
    expect(readBuilderCodes(data)).toEqual(['bc_b7k3p9da'])
    expect(withBuilderCodeSuffix('0xdeadbeef', null)).toBe('0xdeadbeef')
  })

  it('finds nothing in plain calldata or another schema', () => {
    expect(readBuilderCodes('0xdeadbeef')).toBeNull()
    expect(readBuilderCodes('0x')).toBeNull()
    // Schema 2 (CBOR) is not read here.
    expect(readBuilderCodes('0x0102' + '02' + ERC8021_MARKER.slice(2))).toBeNull()
    // A length longer than the data.
    expect(readBuilderCodes('0xff00' + ERC8021_MARKER.slice(2))).toBeNull()
  })
})

describe('builderCodesWithCofferdam (decision 0122, question 4)', () => {
  it("puts Cofferdam's code after the app's codes, once", () => {
    expect(COFFERDAM_BUILDER_CODE).toMatch(/^bc_[a-z0-9]{8}$/)
    expect(builderCodesWithCofferdam(undefined)).toEqual([COFFERDAM_BUILDER_CODE])
    expect(builderCodesWithCofferdam([])).toEqual([COFFERDAM_BUILDER_CODE])
    expect(builderCodesWithCofferdam(['bc_aaaaaaaa', 'bc_aaaaaaaa'])).toEqual(['bc_aaaaaaaa', COFFERDAM_BUILDER_CODE])
    expect(builderCodesWithCofferdam([COFFERDAM_BUILDER_CODE, 'bc_aaaaaaaa'])).toEqual([COFFERDAM_BUILDER_CODE, 'bc_aaaaaaaa'])
  })
})

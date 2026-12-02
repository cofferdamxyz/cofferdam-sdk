// The account's executeBatch calldata (Send by handle's one operation: the transfer and its announcement).
import { describe, expect, it } from 'vitest'
import { Interface } from 'ethers'

import { encodeExecuteBatch } from '../src/index.js'

// The account's own signature (base-contracts `CofferdamAccount4337.executeBatch`), written out here, not imported.
const ACCOUNT = new Interface(['function executeBatch(address[] targets, uint256[] values, bytes[] data)'])

describe('encodeExecuteBatch', () => {
  const token = '0x036CbD53842c5426634e7929541eC2318f3dCF7e'
  const announcer = '0x55649E01B5Df198D18D95b5cc5051630cfD45564'

  it("encodes the account's executeBatch, the calls in order, a missing value as 0 and missing data as empty", () => {
    const data = encodeExecuteBatch([{ to: token, data: '0xa9059cbb' }, { to: announcer, data: '0x01', value: 5n }, { to: token }])
    expect(data.slice(0, 10)).toBe(ACCOUNT.getFunction('executeBatch')!.selector)
    const [targets, values, calls] = ACCOUNT.decodeFunctionData('executeBatch', data)
    expect([...targets]).toEqual([token, announcer, token])
    expect([...values]).toEqual([0n, 5n, 0n])
    expect([...calls]).toEqual(['0xa9059cbb', '0x01', '0x'])
  })

  it('refuses an empty batch rather than send an operation that does nothing', () => {
    expect(() => encodeExecuteBatch([])).toThrow(RangeError)
  })
})

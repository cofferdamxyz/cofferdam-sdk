// Account generations, the Layer A move and the succession statement (workspace decisions 0025 and 0114).
import { describe, expect, it } from 'vitest'
import { AbiCoder, Interface, concat, getAddress, getBytes, keccak256, solidityPacked, toUtf8Bytes } from 'ethers'

import {
  ACCOUNT_GENERATIONS,
  ENTRY_POINT_V07,
  ENTRY_POINT_V09,
  NativeAccountProvider,
  accountReplaySafeHash,
  buildAuthorityCarryOver,
  buildGenerationMove,
  MOVE_WITH_DEPLOY_GAS,
  generationByFactory,
  generationContracts,
  hasBalances,
  previousGenerations,
  readGenerationBalances,
  serializeSuccession,
  successionDigest,
  type AccountGeneration,
  type AuthorityRecord,
  type PasskeySigner,
} from '../src/index.js'

const coder = AbiCoder.defaultAbiCoder()
const SEPOLIA_V07_FACTORY = '0xbfe7c71A3D423316bc8B7C40858eC6B9736847E2'
const NEW_FACTORY = '0x00000000000000000000000000000000000fac70'
// Base Sepolia's v0.9 generation (decision 0114, deployed 2026-12-02).
const V09_FACTORY = '0x925E02964EE5F18A05B6Ee720bD8029919A1343E'
const MOCK_USDC = '0x8c05Df95F91De2D70e0436B774fc9D1f86FF1f51'
const PBRL = '0x9762f60740142cF11C0F32C6e24cd3e86016C0f2'
const TO = '0x00000000000000000000000000000000000000B0'

describe('the generation table', () => {
  it("lists Base Sepolia's v0.7 generation, which a client on another factory finds as previous", () => {
    const v07 = generationByFactory(84532, SEPOLIA_V07_FACTORY.toLowerCase())
    expect(v07?.entryPoint).toBe(ENTRY_POINT_V07)
    expect(previousGenerations(84532, NEW_FACTORY).map((g) => g.id)).toEqual(['base-sepolia-2', 'base-sepolia-1'])
    // The current factory is never its own previous generation; another chain has none.
    expect(previousGenerations(84532, V09_FACTORY).map((g) => g.id)).toEqual(['base-sepolia-1'])
    expect(generationByFactory(84532, V09_FACTORY)?.entryPoint).toBe(ENTRY_POINT_V09)
    expect(previousGenerations(8453, NEW_FACTORY)).toEqual([])
    expect(generationContracts(v07!)).toEqual({
      factory: v07!.factory,
      passkeyModule: v07!.passkeyModule,
      paymaster: v07!.paymaster,
      entryPoint: ENTRY_POINT_V07,
      nullifierRegistry: v07!.nullifierRegistry,
    })
  })

  it('orders previous generations newest first', () => {
    const base = ACCOUNT_GENERATIONS[0]!
    const table: AccountGeneration[] = [
      base,
      { ...base, id: 'b', factory: '0x0000000000000000000000000000000000000002', since: '2026-12-01', entryPoint: ENTRY_POINT_V09 },
      { ...base, id: 'c', factory: NEW_FACTORY, since: '2026-12-03', entryPoint: ENTRY_POINT_V09 },
    ]
    expect(previousGenerations(84532, NEW_FACTORY, table).map((g) => g.id)).toEqual(['b', 'base-sepolia-1'])
  })
})

describe('the move (decision 0025 Layer A)', () => {
  const ERC20 = new Interface(['function transfer(address to, uint256 amount)'])
  const EP = new Interface(['function withdrawTo(address withdrawAddress, uint256 withdrawAmount)'])

  it('transfers each token, withdraws the EntryPoint deposit, then sends the ETH, all to the successor', () => {
    const calls = buildGenerationMove(
      TO,
      { tokens: [{ token: MOCK_USDC, amount: 680_000_000n }, { token: PBRL, amount: 0n }], eth: 7n, deposit: 3n },
      ENTRY_POINT_V07,
    )
    expect(calls).toEqual([
      { to: MOCK_USDC, data: ERC20.encodeFunctionData('transfer', [TO, 680_000_000n]) },
      { to: ENTRY_POINT_V07, data: EP.encodeFunctionData('withdrawTo', [TO, 3n]) },
      { to: TO, value: 7n, data: '0x' },
    ])
  })

  it('deploys the new account first when given its deploy call, and may only deploy', () => {
    const FACTORY = '0x925E02964EE5F18A05B6Ee720bD8029919A1343E'
    const deploy = { to: FACTORY.toLowerCase(), value: 0n, data: '0xabcdef' }
    const calls = buildGenerationMove(TO, { tokens: [{ token: MOCK_USDC, amount: 5n }], eth: 0n, deposit: 0n }, ENTRY_POINT_V07, deploy)
    expect(calls).toEqual([
      { to: FACTORY, data: '0xabcdef' },
      { to: MOCK_USDC, data: ERC20.encodeFunctionData('transfer', [TO, 5n]) },
    ])
    const empty = { tokens: [{ token: MOCK_USDC, amount: 0n }], eth: 0n, deposit: 0n }
    expect(buildGenerationMove(TO, empty, ENTRY_POINT_V07, deploy)).toEqual([{ to: FACTORY, data: '0xabcdef' }])
    expect(() => buildGenerationMove(TO, empty, ENTRY_POINT_V07, { ...deploy, value: 1n })).toThrow(/with value/)
    expect(MOVE_WITH_DEPLOY_GAS).toBeLessThanOrEqual(5_000_000n)
  })

  it('refuses a move with nothing in it, a negative balance or a bad recipient', () => {
    const empty = { tokens: [{ token: MOCK_USDC, amount: 0n }], eth: 0n, deposit: 0n }
    expect(hasBalances(empty)).toBe(false)
    expect(hasBalances({ ...empty, deposit: 1n })).toBe(true)
    expect(() => buildGenerationMove(TO, empty, ENTRY_POINT_V07)).toThrow(/nothing to move/)
    expect(() => buildGenerationMove(TO, { ...empty, tokens: [{ token: MOCK_USDC, amount: -1n }] }, ENTRY_POINT_V07)).toThrow(/negative/)
    expect(() => buildGenerationMove('0x1234', { ...empty, eth: 1n }, ENTRY_POINT_V07)).toThrow()
    const twice = { tokens: [{ token: MOCK_USDC, amount: 1n }, { token: MOCK_USDC.toLowerCase(), amount: 1n }], eth: 0n, deposit: 0n }
    expect(() => buildGenerationMove(TO, twice, ENTRY_POINT_V07)).toThrow(/twice/)
  })

  it('reads the tokens, the ETH and the EntryPoint deposit', async () => {
    const BAL = new Interface(['function balanceOf(address) view returns (uint256)'])
    const held: Record<string, bigint> = { [MOCK_USDC.toLowerCase()]: 5n, [PBRL.toLowerCase()]: 6n, [ENTRY_POINT_V07.toLowerCase()]: 2n }
    const runner = {
      provider: null,
      getBalance: async () => 9n,
      call: async (tx: { to: string; data: string }) => {
        expect(BAL.decodeFunctionData('balanceOf', tx.data)[0]).toBe(TO)
        return coder.encode(['uint256'], [held[tx.to.toLowerCase()]!])
      },
    }
    const b = await readGenerationBalances(runner as never, TO, [MOCK_USDC, PBRL], ENTRY_POINT_V07)
    expect(b).toEqual({ eth: 9n, deposit: 2n, tokens: [{ token: MOCK_USDC, amount: 5n }, { token: PBRL, amount: 6n }] })
  })
})

describe('the succession statement', () => {
  const previous = '0x00000000000000000000000000000000000000A0'
  const statement = {
    previous,
    successor: TO,
    successorFactory: getAddress(NEW_FACTORY),
    salt: keccak256(toUtf8Bytes('cofferdam-native-account|cofferdam-1')),
    authorityId: 0n,
    issuedAt: 1_796_000_000,
  }

  /** EIP-712, written out with keccak and abi.encode, independent of ethers' encoder. */
  function manual(chainId: number) {
    const domainType = keccak256(toUtf8Bytes('EIP712Domain(string name,string version,uint256 chainId)'))
    const ds = keccak256(coder.encode(['bytes32', 'bytes32', 'bytes32', 'uint256'], [
      domainType, keccak256(toUtf8Bytes('Cofferdam Succession')), keccak256(toUtf8Bytes('1')), chainId,
    ]))
    const typeHash = keccak256(toUtf8Bytes(
      'AccountSuccession(address previous,address successor,address successorFactory,bytes32 salt,uint256 authorityId,uint48 issuedAt)',
    ))
    const sh = keccak256(coder.encode(['bytes32', 'address', 'address', 'address', 'bytes32', 'uint256', 'uint48'], [
      typeHash, statement.previous, statement.successor, statement.successorFactory, statement.salt, statement.authorityId, statement.issuedAt,
    ]))
    return keccak256(concat(['0x1901', ds, sh]))
  }

  /** `CofferdamAccount4337.replaySafeHash`, written out (OpenZeppelin EIP712, "Cofferdam Account", "1"). */
  function replaySafe(chainId: number, account: string, digest: string) {
    const domainType = keccak256(toUtf8Bytes('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'))
    const ds = keccak256(coder.encode(['bytes32', 'bytes32', 'bytes32', 'uint256', 'address'], [
      domainType, keccak256(toUtf8Bytes('Cofferdam Account')), keccak256(toUtf8Bytes('1')), chainId, account,
    ]))
    const sh = keccak256(coder.encode(['bytes32', 'bytes32'], [keccak256(toUtf8Bytes('CofferdamAccountMessage(bytes32 hash)')), digest]))
    return keccak256(concat(['0x1901', ds, sh]))
  }

  it('hashes as EIP-712 under the succession domain, and wraps as the account does for ERC-1271', () => {
    const d = successionDigest(84532, statement)
    expect(d).toBe(manual(84532))
    expect(successionDigest(8453, statement)).not.toBe(d)
    // The vector cofferdam-api's test/handlesSuccession.test.ts pins too.
    expect(d).toBe('0x5075ea16dbcb402b30024a5bc90f6d658f39e2eae707b83ea860eb303f817cc5')
    expect(accountReplaySafeHash(84532, previous, d)).toBe(replaySafe(84532, previous, d))
    expect(() => successionDigest(84532, { ...statement, salt: '0x12' })).toThrow(/salt/)
    expect(() => successionDigest(84532, { ...statement, issuedAt: -1 })).toThrow(/issuedAt/)
    expect(serializeSuccession(statement).authorityId).toBe('0')
  })

  it("is signed by the previous account's passkey over the replay-safe hash, prefixed with the authority id", async () => {
    const signed: string[] = []
    const signer: PasskeySigner = {
      publicKey: async () => ({ x: 1n, y: 2n }) as never,
      sign: async (digest: Uint8Array) => {
        signed.push(Buffer.from(digest).toString('hex'))
        return '0xabcd'
      },
    }
    const provider = new NativeAccountProvider({
      scope: 'test',
      rpcUrl: 'http://127.0.0.1:1',
      chainId: 84532,
      contracts: { factory: SEPOLIA_V07_FACTORY, passkeyModule: ACCOUNT_GENERATIONS[0]!.passkeyModule },
      userId: 'cofferdam-1',
      signer,
    })
    ;(provider as unknown as { cachedAddress: string }).cachedAddress = previous // derived, not pinned
    const { statement: s, signature } = await provider.signSuccession({ successor: TO, successorFactory: NEW_FACTORY, issuedAt: statement.issuedAt })
    expect(s).toEqual(statement)
    expect('0x' + signed[0]).toBe(replaySafe(84532, previous, manual(84532)))
    expect(signature).toBe(solidityPacked(['uint256', 'bytes'], [0n, '0xabcd']))
    expect(getBytes(signature).length).toBe(34)
  })

  it('refuses to sign for a pinned account or another authority than the genesis one', async () => {
    const signer: PasskeySigner = { publicKey: async () => ({ x: 1n, y: 2n }) as never, sign: async () => '0xabcd' }
    const base = {
      scope: 'test',
      rpcUrl: 'http://127.0.0.1:1',
      chainId: 84532,
      contracts: { factory: SEPOLIA_V07_FACTORY, passkeyModule: ACCOUNT_GENERATIONS[0]!.passkeyModule },
      userId: 'cofferdam-1',
      signer,
    }
    const linked = new NativeAccountProvider({ ...base, accountAddress: previous, authorityId: 1 })
    await expect(linked.signSuccession({ successor: TO, successorFactory: NEW_FACTORY })).rejects.toThrow(/genesis passkey/)
    const pinned = new NativeAccountProvider({ ...base, accountAddress: previous })
    await expect(pinned.signSuccession({ successor: TO, successorFactory: NEW_FACTORY })).rejects.toThrow(/genesis passkey/)
  })
})

describe("the provider's EntryPoint", () => {
  const FACTORY = new Interface(['function ENTRY_POINT() view returns (address)'])

  function provider(entryPoint?: string, pinned = ENTRY_POINT_V09) {
    const p = new NativeAccountProvider({
      scope: 'test',
      rpcUrl: 'http://127.0.0.1:1',
      chainId: 84532,
      contracts: { factory: NEW_FACTORY, passkeyModule: ACCOUNT_GENERATIONS[0]!.passkeyModule, ...(entryPoint ? { entryPoint } : {}) },
    })
    let calls = 0
    ;(p as unknown as { chainProvider: unknown }).chainProvider = {
      provider: null,
      call: async (tx: { to: string; data: string }) => {
        calls++
        expect(tx.data).toBe(FACTORY.getFunction('ENTRY_POINT')!.selector)
        return coder.encode(['address'], [pinned])
      },
    }
    return { p, calls: () => calls }
  }

  it("is the factory's, read once, with no v0.7 default (decision 0114)", async () => {
    const { p, calls } = provider()
    expect(await p.entryPointAddress()).toBe(ENTRY_POINT_V09)
    expect(await p.entryPointAddress()).toBe(ENTRY_POINT_V09)
    expect(calls()).toBe(1)
  })

  it('refuses a configured EntryPoint that is not the factory’s', async () => {
    await expect(provider(ENTRY_POINT_V07).p.entryPointAddress()).rejects.toThrow(/not the factory's EntryPoint/)
    expect(await provider(ENTRY_POINT_V09.toLowerCase()).p.entryPointAddress()).toBe(ENTRY_POINT_V09)
  })
})

describe('the linked phones (decision 0025 Layer A)', () => {
  const ACCOUNT = '0x00000000000000000000000000000000000000c0'
  const OLD_MODULE = '0xd62c4deDeD3E2fEF52c8733aa1c899C7714a87C5'
  const NEW_MODULE = '0x00000000000000000000000000000000000000d1'
  const PARTNER = '0x00000000000000000000000000000000000000e1'
  const ADD = new Interface([
    'function addAuthority(address newModule, bytes newConfig, (address[] targets, bytes4[] selectors, bytes32[] codeHashes, bytes4[] codeSelectors, uint256 valueCap, uint48 expiry) permission)',
  ])
  const rec = (o: Partial<AuthorityRecord>): AuthorityRecord =>
    ({ id: 0, module: OLD_MODULE, tier: 'high', kind: 'passkey', active: true, isPasskey: true, isSelf: false, config: '0x' + '11'.repeat(64), probationEndsAt: null, ...o }) as AuthorityRecord

  it("re-adds every other active High on the new account, the old WebAuthn module mapped to the new one", () => {
    const calls = buildAuthorityCarryOver(
      ACCOUNT,
      [
        rec({ id: 0, isSelf: true }),
        rec({ id: 2, config: '0x' + '33'.repeat(64) }),
        rec({ id: 1, config: '0x' + '22'.repeat(64), module: PARTNER }),
        rec({ id: 3, active: false }),
        rec({ id: 4, tier: 'partner', module: PARTNER }),
      ],
      { previous: OLD_MODULE, current: NEW_MODULE },
    )
    expect(calls.map((c) => c.to)).toEqual([getAddress(ACCOUNT), getAddress(ACCOUNT)])
    const [first, second] = calls.map((c) => ADD.decodeFunctionData('addAuthority', c.data!))
    expect([first![0], first![1]]).toEqual([getAddress(PARTNER), '0x' + '22'.repeat(64)])
    expect([second![0], second![1]]).toEqual([getAddress(NEW_MODULE), '0x' + '33'.repeat(64)])
    expect(second![2].targets).toEqual([])
  })

  it('adds nothing the new account already holds, and counts its live passkeys against the cap (a retry)', () => {
    const old = [rec({ id: 0 }), rec({ id: 1, config: '0x' + '22'.repeat(64) }), rec({ id: 2, config: '0x' + '33'.repeat(64) })]
    const mods = { previous: OLD_MODULE, current: NEW_MODULE }
    // The first op landed although its outcome was unknown: the retry adds nothing.
    const held = [rec({ id: 0 }), rec({ id: 1, config: '0x' + '22'.repeat(64) }), rec({ id: 2, config: '0x' + '33'.repeat(64) })]
    expect(buildAuthorityCarryOver(ACCOUNT, old, mods, held)).toEqual([])
    // Half landed: only the other one.
    const half = buildAuthorityCarryOver(ACCOUNT, old, mods, held.slice(0, 2))
    expect(half.map((c) => ADD.decodeFunctionData('addAuthority', c.data!)[1])).toEqual(['0x' + '33'.repeat(64)])
    // A third passkey linked on the new account meanwhile: two more would pass the cap.
    const crowded = [rec({ id: 0 }), rec({ id: 1, config: '0x' + '44'.repeat(64) })]
    expect(() => buildAuthorityCarryOver(ACCOUNT, old, mods, crowded)).toThrow(/holds 3/)
  })

  it('adds nothing for an account with one passkey, and refuses more passkeys than the account holds', () => {
    expect(buildAuthorityCarryOver(ACCOUNT, [rec({ id: 0 })], { previous: OLD_MODULE, current: NEW_MODULE })).toEqual([])
    const four = [0, 1, 2, 3].map((id) => rec({ id }))
    expect(() => buildAuthorityCarryOver(ACCOUNT, four, { previous: OLD_MODULE, current: NEW_MODULE })).toThrow(/holds 3/)
  })
})

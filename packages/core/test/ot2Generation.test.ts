import { describe, expect, it, vi } from 'vitest'
import { secp256k1 } from '@noble/curves/secp256k1'
import {
  AbiCoder,
  Interface,
  getAddress,
  keccak256,
  recoverAddress,
  toUtf8Bytes,
  type Provider,
} from 'ethers'
import {
  ENTRY_POINT_V07,
  ENTRY_POINT_V09,
  ERC5564_ANNOUNCER_SINGLETON,
  ONE_TIME_MAX_VALID_TIMESTAMP,
  ONE_TIME_SIG_KIND_PAYMENT,
  OT2_EXECUTE_USER_OP_SELECTOR,
  OT2_FACTORY_ABI,
  buildOT2PaymentUserOp,
  classifyStealthReceiptAddress,
  encodeMetaAddress,
  encodeOT2PaymentCallData,
  encodeOneTimeAccountSetDelegate,
  encodeStealthErc20Metadata,
  encodeStealthViewTagMetadata,
  erc1167InitCodeHash,
  erc1167RuntimeCodeHash,
  generateStealthAddress,
  isValidOT2AnnouncementMetadata,
  oneTimeAccountAddress,
  oneTimeFactoryFromGeneration,
  ot2ContributionDigest,
  planOneTimeGenerationSpend,
  scanAnnouncementAcrossGenerations,
  secp256k1Address,
  validateOneTimeGenerationDescriptor,
  verifyOneTimeGenerationOnChain,
  type OneTimeGenerationDescriptor,
} from '../src/index.js'
import { FIXTURE_ONE_TIME_FACTORY } from './fixtures/oneTimeFactory.js'

const addr = (digit: string) => getAddress(`0x${digit.repeat(40)}`)

const IMPL_OT1 = getAddress('0x1000000000000000000000000000000000000001')
const IMPL_OT2 = getAddress('0x2000000000000000000000000000000000000002')
const TOKEN_USDC = getAddress('0x036CbD53842c5426634e7929541eC2318f3dCF7e')

function makeDescriptor(overrides: Partial<OneTimeGenerationDescriptor> = {}): OneTimeGenerationDescriptor {
  const protocol = overrides.protocol ?? 'ot2'
  const implementation = overrides.implementation ?? (protocol === 'ot2' ? IMPL_OT2 : IMPL_OT1)
  return {
    id: protocol === 'ot2' ? 'ot2-sepolia-test' : 'ot1-sepolia-test',
    chainId: 84532,
    protocol,
    derivationVersion: 'signer-salt-erc1167-v1',
    encodingVersion: protocol === 'ot2' ? 'ot2-payment-v1' : 'ot1-execute-v1',
    factory: protocol === 'ot2' ? getAddress('0x3000000000000000000000000000000000000003') : getAddress('0x19d57AF6Dc6CBc833EBBc58a06Cc4DCBBF84F945'),
    implementation,
    initCodeHash: erc1167InitCodeHash(implementation),
    cloneRuntimeCodeHash: erc1167RuntimeCodeHash(implementation),
    deploymentBlock: 73_000_000,
    entryPoint: ENTRY_POINT_V09,
    token: TOKEN_USDC,
    announcer: ERC5564_ANNOUNCER_SINGLETON,
    paymaster: getAddress('0x4000000000000000000000000000000000000004'),
    capabilities: {
      issueReceipts: protocol === 'ot2',
      multiSourceSettlement: protocol === 'ot2',
      escrowDelegate: true,
    },
    ...overrides,
  }
}

describe('OT2 protocol §2 independent reference vectors', () => {
  it('matches the selector, payment callData hash, and EIP-712 Contribution digest byte for byte', () => {
    expect(OT2_EXECUTE_USER_OP_SELECTOR).toBe('0x8dd7712f')

    const callData = encodeOT2PaymentCallData({
      token: addr('1'),
      recipient: addr('2'),
      total: 75_000_000n,
      leadAmount: 50_000_000n,
      validUntil: 2_000_000_000n,
      peers: [{ signer: addr('3'), amount: 25_000_000n }],
      ephemeralKey: '0x',
      metadata: '0x',
    })
    expect(keccak256(callData)).toBe('0x50b709ecb1a1a84a5deda809273617068c0b1df369660fab55f0328ce10b3f2d')

    const digest = ot2ContributionDigest(
      { chainId: 84532, verifyingContract: addr('4') },
      {
        userOpHash: `0x${'aa'.repeat(32)}`,
        lead: addr('5'),
        token: addr('1'),
        recipient: addr('2'),
        amount: 25_000_000n,
      },
    )
    expect(digest).toBe('0xa6d74fe43eaf694ae57f6f08c43d0769c819ca8cd079a9fbbf4a453d8936246f')
  })
})

describe('Option A ERC-5564 metadata & EntryPoint v0.9 timestamp guards', () => {
  const validEphem = `0x02${'11'.repeat(32)}`

  it('accepts 1-byte viewTag and canonical 57-byte ERC-20 metadata, and rejects spoofed or oversized payloads', () => {
    const oneByte = encodeStealthViewTagMetadata(0xab)
    expect(oneByte).toBe('0xab')
    expect(isValidOT2AnnouncementMetadata(oneByte, { viewTag: 0xab, token: TOKEN_USDC, total: 75_000_000n })).toBe(true)
    expect(isValidOT2AnnouncementMetadata(oneByte, { viewTag: 0xac, token: TOKEN_USDC, total: 75_000_000n })).toBe(false)

    const canonical = encodeStealthErc20Metadata(0x01, TOKEN_USDC, 75_000_000n)
    expect((canonical.length - 2) / 2).toBe(57)
    expect(isValidOT2AnnouncementMetadata(canonical, { viewTag: 0x01, token: TOKEN_USDC, total: 75_000_000n })).toBe(true)

    expect(() =>
      encodeOT2PaymentCallData({
        token: TOKEN_USDC,
        recipient: addr('2'),
        total: 75_000_000n,
        leadAmount: 75_000_000n,
        validUntil: 2_000_000_000n,
        peers: [],
        ephemeralKey: validEphem,
        metadata: canonical,
      }),
    ).not.toThrow()

    const spoofToken = encodeStealthErc20Metadata(0x01, addr('9'), 75_000_000n)
    const spoofAmount = encodeStealthErc20Metadata(0x01, TOKEN_USDC, 1n)
    const oversized = `0x01${'aa'.repeat(512)}`
    for (const badMetadata of ['0x01abcd', oversized, spoofToken, spoofAmount]) {
      expect(isValidOT2AnnouncementMetadata(badMetadata, { token: TOKEN_USDC, total: 75_000_000n })).toBe(false)
      expect(() =>
        encodeOT2PaymentCallData({
          token: TOKEN_USDC,
          recipient: addr('2'),
          total: 75_000_000n,
          leadAmount: 75_000_000n,
          validUntil: 2_000_000_000n,
          peers: [],
          ephemeralKey: validEphem,
          metadata: badMetadata,
        }),
      ).toThrow(/metadata/i)
    }
  })

  it('enforces EntryPoint v0.9 bit-47 ceiling on OT2 validUntil and OT1/OT2 setDelegate expiry, plus peer ordering', () => {
    const bit47 = 0x800000000000n
    expect(ONE_TIME_MAX_VALID_TIMESTAMP).toBe(0x7fffffffffffn)

    for (const badValidUntil of [0n, 1n, bit47]) {
      expect(() =>
        encodeOT2PaymentCallData({
          token: TOKEN_USDC,
          recipient: addr('2'),
          total: 50_000_000n,
          leadAmount: 50_000_000n,
          validUntil: badValidUntil,
          peers: [],
        }),
      ).toThrow(/validUntil/i)
    }

    expect(() =>
      encodeOT2PaymentCallData({
        token: TOKEN_USDC,
        recipient: addr('2'),
        total: 75_000_000n,
        leadAmount: 25_000_000n,
        validUntil: 2_000_000_000n,
        peers: [
          { signer: addr('4'), amount: 25_000_000n },
          { signer: addr('3'), amount: 25_000_000n },
        ],
      }),
    ).toThrow(/strictly increasing/i)

    const q = `0x${'11'.repeat(32)}`
    for (const badExpiry of [0n, bit47]) {
      expect(() =>
        encodeOneTimeAccountSetDelegate({ qx: q, qy: q, target: addr('2'), expiry: badExpiry, selectors: ['0x12345678'] }),
      ).toThrow(/expiry/i)
    }
    expect(() =>
      encodeOneTimeAccountSetDelegate({
        qx: q,
        qy: q,
        target: addr('2'),
        expiry: ONE_TIME_MAX_VALID_TIMESTAMP,
        selectors: ['0x12345678'],
      }),
    ).not.toThrow()
  })
})

describe('OneTimeGenerationDescriptor validation & on-chain verification', () => {
  it('rejects fixture factories, wrong chains, non-v0.9 EntryPoints, hash mismatches, and disabled issuance when required', () => {
    const validOt2 = makeDescriptor({ protocol: 'ot2' })
    expect(validateOneTimeGenerationDescriptor(validOt2, { expectedChainId: 84532, requireIssuanceEnabled: true }).id).toBe(
      'ot2-sepolia-test',
    )

    // Historical OT1 with issueReceipts=false is valid for reads, rejected when issuance is required
    const retiredOt1 = makeDescriptor({ protocol: 'ot1' })
    expect(validateOneTimeGenerationDescriptor(retiredOt1).capabilities.issueReceipts).toBe(false)
    expect(() => validateOneTimeGenerationDescriptor(retiredOt1, { requireIssuanceEnabled: true })).toThrow(/issuance disabled/)

    // Fixture placeholder factory or initCodeHash is rejected
    expect(() =>
      validateOneTimeGenerationDescriptor(makeDescriptor({ factory: FIXTURE_ONE_TIME_FACTORY.address })),
    ).toThrow(/fixture placeholder/)
    expect(() =>
      validateOneTimeGenerationDescriptor(makeDescriptor({ initCodeHash: FIXTURE_ONE_TIME_FACTORY.initCodeHash })),
    ).toThrow(/fixture placeholder/)

    // Wrong chain, v0.7 EntryPoint, mismatched hashes, bad capability combo
    expect(() => validateOneTimeGenerationDescriptor(validOt2, { expectedChainId: 8453 })).toThrow(/targets chain 84532/)
    expect(() => validateOneTimeGenerationDescriptor(makeDescriptor({ entryPoint: ENTRY_POINT_V07 }))).toThrow(/EntryPoint v0.9/)
    expect(() =>
      validateOneTimeGenerationDescriptor(makeDescriptor({ initCodeHash: `0x${'ff'.repeat(32)}` })),
    ).toThrow(/initCodeHash/)
    expect(() =>
      validateOneTimeGenerationDescriptor(makeDescriptor({ cloneRuntimeCodeHash: `0x${'ee'.repeat(32)}` })),
    ).toThrow(/cloneRuntimeCodeHash/)
    expect(() =>
      validateOneTimeGenerationDescriptor(
        makeDescriptor({ protocol: 'ot1', capabilities: { issueReceipts: false, multiSourceSettlement: true, escrowDelegate: true } }),
      ),
    ).toThrow(/multiSourceSettlement/)
  })

  it('verifies OT2 factory and paymaster immutables on chain and rejects drift', async () => {
    const desc = makeDescriptor({ protocol: 'ot2' })
    const factoryIface = new Interface(OT2_FACTORY_ABI as unknown as string[])
    const pmIface = new Interface([
      'function entryPoint() view returns (address)',
      'function FACTORY() view returns (address)',
      'function CLONE_RUNTIME_CODE_HASH() view returns (bytes32)',
    ])

    const makeMockProvider = (driftToken?: string) =>
      ({
        getNetwork: vi.fn(async () => ({ chainId: 84532n })),
        getCode: vi.fn(async () => '0x6001'),
        call: vi.fn(async (tx: { to?: string; data?: string }) => {
          const to = getAddress(tx.to!)
          const sel = tx.data!.slice(0, 10)
          if (to === desc.factory) {
            if (sel === factoryIface.getFunction('ENTRY_POINT')!.selector) return factoryIface.encodeFunctionResult('ENTRY_POINT', [desc.entryPoint])
            if (sel === factoryIface.getFunction('IMPLEMENTATION')!.selector) return factoryIface.encodeFunctionResult('IMPLEMENTATION', [desc.implementation])
            if (sel === factoryIface.getFunction('TOKEN')!.selector) return factoryIface.encodeFunctionResult('TOKEN', [driftToken ?? desc.token])
            if (sel === factoryIface.getFunction('ANNOUNCER')!.selector) return factoryIface.encodeFunctionResult('ANNOUNCER', [desc.announcer])
            if (sel === factoryIface.getFunction('INIT_CODE_HASH')!.selector) return factoryIface.encodeFunctionResult('INIT_CODE_HASH', [desc.initCodeHash])
            if (sel === factoryIface.getFunction('CLONE_RUNTIME_CODE_HASH')!.selector) {
              return factoryIface.encodeFunctionResult('CLONE_RUNTIME_CODE_HASH', [desc.cloneRuntimeCodeHash])
            }
          }
          if (to === desc.paymaster) {
            if (sel === pmIface.getFunction('entryPoint')!.selector) return pmIface.encodeFunctionResult('entryPoint', [desc.entryPoint])
            if (sel === pmIface.getFunction('FACTORY')!.selector) return pmIface.encodeFunctionResult('FACTORY', [desc.factory])
            if (sel === pmIface.getFunction('CLONE_RUNTIME_CODE_HASH')!.selector) {
              return pmIface.encodeFunctionResult('CLONE_RUNTIME_CODE_HASH', [desc.cloneRuntimeCodeHash])
            }
          }
          throw new Error(`unexpected call ${to} ${sel}`)
        }),
      }) as unknown as Provider

    await expect(verifyOneTimeGenerationOnChain(desc, makeMockProvider())).resolves.toMatchObject({ id: desc.id })
    await expect(verifyOneTimeGenerationOnChain(desc, makeMockProvider(addr('9')))).rejects.toThrow(/disagree/)
  })
})

describe('Multi-generation stealth scanning, classification & spend planning', () => {
  const ot1 = makeDescriptor({ protocol: 'ot1' })
  const ot2 = makeDescriptor({ protocol: 'ot2' })
  const factories = [oneTimeFactoryFromGeneration(ot2), oneTimeFactoryFromGeneration(ot1)]

  it('scans OT2, historical OT1, and stock ERC-5564 EOA receipts in one pass without mixing types', () => {
    const spendPriv = new Uint8Array(32).fill(3)
    const viewPriv = new Uint8Array(32).fill(4)
    const spendPub = secp256k1.getPublicKey(spendPriv, true)
    const viewPub = secp256k1.getPublicKey(viewPriv, true)
    const meta = encodeMetaAddress(spendPub, viewPub)

    const genOt2 = generateStealthAddress(meta, factories[0]!)
    const genOt1 = generateStealthAddress(meta, factories[1]!)
    const genEoa = generateStealthAddress(meta, factories[0]!)

    const matchOt2 = scanAnnouncementAcrossGenerations(
      { stealthAddress: genOt2.account, ephemeralPublicKey: genOt2.ephemeralPublicKey, viewTag: genOt2.viewTag },
      { viewingPrivateKey: viewPriv, spendingPublicKey: spendPub, factories },
    )
    expect(matchOt2).toMatchObject({ kind: 'account', generationId: ot2.id, account: genOt2.account, signer: genOt2.signer })

    const matchOt1 = scanAnnouncementAcrossGenerations(
      { stealthAddress: genOt1.account, ephemeralPublicKey: genOt1.ephemeralPublicKey, viewTag: genOt1.viewTag },
      { viewingPrivateKey: viewPriv, spendingPublicKey: spendPub, factories },
    )
    expect(matchOt1).toMatchObject({ kind: 'account', generationId: ot1.id, account: genOt1.account, signer: genOt1.signer })

    // Stock external ERC-5564 scheme-1 wallet pays raw EOA `signer` directly
    const matchEoa = scanAnnouncementAcrossGenerations(
      { stealthAddress: genEoa.signer, ephemeralPublicKey: genEoa.ephemeralPublicKey, viewTag: genEoa.viewTag },
      { viewingPrivateKey: viewPriv, spendingPublicKey: spendPub, factories },
    )
    expect(matchEoa).toMatchObject({ kind: 'eoa', generationId: null, account: genEoa.signer, signer: genEoa.signer })

    expect(classifyStealthReceiptAddress(genOt1.signer, genOt1.account, factories)).toEqual({
      kind: 'account',
      generationId: ot1.id,
      account: genOt1.account,
    })
    expect(classifyStealthReceiptAddress(genEoa.signer, genEoa.signer, factories)).toEqual({
      kind: 'eoa',
      generationId: null,
      account: genEoa.signer,
    })
    expect(classifyStealthReceiptAddress(genEoa.signer, addr('9'), factories)).toBeNull()
  })

  it('plans 50 + 25 = 75 USDC inside OT2 while excluding OT1, raw EOAs, and unresolved rows', () => {
    const f2 = factories[0]!
    const f1 = factories[1]!
    const s1 = secp256k1Address(new Uint8Array(32).fill(11))
    const s2 = secp256k1Address(new Uint8Array(32).fill(12))
    const s3 = secp256k1Address(new Uint8Array(32).fill(13))
    const sLegacy = secp256k1Address(new Uint8Array(32).fill(14))
    const sEoa = secp256k1Address(new Uint8Array(32).fill(15))

    const receipts = [
      { account: oneTimeAccountAddress(s1, f2), signer: s1, balance: 50_000_000n, kind: 'account' as const, generationId: ot2.id },
      { account: oneTimeAccountAddress(s2, f2), signer: s2, balance: 50_000_000n, kind: 'account' as const, generationId: ot2.id },
      { account: oneTimeAccountAddress(s3, f2), signer: s3, balance: 10_000_000n, kind: 'account' as const, generationId: ot2.id },
      { account: oneTimeAccountAddress(sLegacy, f1), signer: sLegacy, balance: 80_000_000n, kind: 'account' as const, generationId: ot1.id },
      { account: sEoa, signer: sEoa, balance: 40_000_000n, kind: 'eoa' as const, generationId: null },
      { account: addr('8'), signer: addr('8'), balance: 5_000_000n, kind: 'account' as const, generationId: null },
    ]

    const plan = planOneTimeGenerationSpend(receipts, 75_000_000n, ot2)
    expect(plan.status).toBe('ok')
    expect(plan.eligibleBalance).toBe(110_000_000n)
    expect(plan.legacyAccountBalance).toBe(80_000_000n)
    expect(plan.eoaBalance).toBe(40_000_000n)
    expect(plan.unresolvedBalance).toBe(5_000_000n)
    expect(plan.total).toBe(75_000_000n)
    expect(plan.linksAddresses).toBe(true)
    expect(plan.lead?.amount).toBe(50_000_000n)
    expect(plan.peers).toHaveLength(1)
    expect(plan.peers[0]!.amount).toBe(25_000_000n)

    // Exceeding maxPeers reports exceeds_max_sources rather than silently dropping funds
    const capped = planOneTimeGenerationSpend(receipts, 105_000_000n, ot2, { maxPeers: 1 })
    expect(capped.status).toBe('exceeds_max_sources')
    expect(capped.maxPayableInOneOp).toBe(100_000_000n)
    expect(capped.lead).toBeNull()
  })
})

describe('buildOT2PaymentUserOp', () => {
  it('sorts peers ascending by uint160(signer), packs 52-byte paymasterAndData, and signs lead + EIP-712 peers', async () => {
    const ot2 = makeDescriptor({ protocol: 'ot2' })
    const leadKey = new Uint8Array(32).fill(21)
    const peerKeyA = new Uint8Array(32).fill(22)
    const peerKeyB = new Uint8Array(32).fill(23)
    const leadSigner = secp256k1Address(leadKey)
    const peerSignerA = secp256k1Address(peerKeyA)
    const peerSignerB = secp256k1Address(peerKeyB)
    // Intentionally pass peers in descending order to verify buildOT2PaymentUserOp sorts them
    const descendingPeers =
      BigInt(peerSignerA) > BigInt(peerSignerB)
        ? [
            { privateKey: peerKeyA, amount: 15_000_000n },
            { privateKey: peerKeyB, amount: 10_000_000n },
          ]
        : [
            { privateKey: peerKeyB, amount: 10_000_000n },
            { privateKey: peerKeyA, amount: 15_000_000n },
          ]

    const fakeHash = keccak256(toUtf8Bytes('ot2-op-hash'))
    const epIface = new Interface([
      'function getNonce(address,uint192) view returns (uint256)',
      'function getUserOpHash((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)) view returns (bytes32)',
    ])
    const provider = {
      getCode: vi.fn(async () => '0x'),
      getFeeData: vi.fn(async () => ({ maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 100_000_000n })),
      call: vi.fn(async (tx: { data?: string }) => {
        if (tx.data?.startsWith(epIface.getFunction('getNonce')!.selector)) {
          return epIface.encodeFunctionResult('getNonce', [0n])
        }
        return epIface.encodeFunctionResult('getUserOpHash', [fakeHash])
      }),
    } as unknown as Provider

    const ephemPub = secp256k1.getPublicKey(new Uint8Array(32).fill(31), true)
    const metadata = encodeStealthErc20Metadata(0x07, ot2.token, 75_000_000n)
    const built = await buildOT2PaymentUserOp({
      generation: ot2,
      leadPrivateKey: leadKey,
      leadAmount: 50_000_000n,
      peers: descendingPeers,
      recipient: addr('7'),
      validUntil: 2_000_000_000n,
      announcement: { ephemeralPublicKey: ephemPub, metadata },
      provider,
    })

    expect(built.needsDeploy).toBe(true)
    expect(built.total).toBe(75_000_000n)
    expect(built.peers).toHaveLength(2)
    expect(BigInt(built.peers[0]!.signer) < BigInt(built.peers[1]!.signer)).toBe(true)
    expect((built.userOp.paymasterAndData.length - 2) / 2).toBe(52)
    expect(built.userOp.signature.startsWith(ONE_TIME_SIG_KIND_PAYMENT)).toBe(true)
    expect((built.userOp.signature.length - 2) / 2).toBe(66 + 65 * 2)

    // Verify callData decodes with sorted peers
    expect(built.userOp.callData.slice(0, 10)).toBe(OT2_EXECUTE_USER_OP_SELECTOR)
    const decoded = AbiCoder.defaultAbiCoder().decode(
      ['address', 'address', 'uint256', 'uint256', 'uint48', 'tuple(address signer,uint256 amount)[]', 'bytes', 'bytes'],
      '0x' + built.userOp.callData.slice(10),
    )
    expect(decoded[2]).toBe(75_000_000n)
    expect((decoded[5] as unknown[]).length).toBe(2)

    // Verify lead and both peer signatures recover cleanly
    const leadSig = '0x' + built.userOp.signature.slice(4, 134)
    expect(recoverAddress(fakeHash, leadSig)).toBe(leadSigner)

    for (let i = 0; i < built.peers.length; i++) {
      const peer = built.peers[i]!
      const peerSig = '0x' + built.userOp.signature.slice(134 + i * 130, 134 + (i + 1) * 130)
      const digest = ot2ContributionDigest(
        { chainId: ot2.chainId, verifyingContract: peer.account },
        { userOpHash: fakeHash, lead: built.leadAccount, token: ot2.token, recipient: addr('7'), amount: peer.amount },
      )
      expect(recoverAddress(digest, peerSig)).toBe(peer.signer)
    }
  })
})

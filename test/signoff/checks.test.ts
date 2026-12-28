import {
  addProof,
  checkGrantedDelegation,
  checkRequest,
  chooseCertificate,
  consentUses,
  credentialStatusOf,
  isSignoffInvitationUrl,
  issueDelegation,
  privateTermsDigest,
  type SignoffIdentity,
  SignoffProblem,
  SignoffRefusal,
  type SignoffRequest,
  verifyProofs,
} from '../../src/signoff/index.js'
import { ed25519Jwk, type Trust } from '../../src/common/index.js'
import type { CawgCertificate } from '../../src/cert-enroll/index.js'
import { fakeAgentContext } from '../helpers.js'

type Json = Record<string, unknown>

const { agentContext, newKey } = fakeAgentContext()
const wallet = newKey('wallet')
const requester = newKey('requester')
const principal = newKey('principal')
const stranger = newKey('stranger')

const ROOT = 'root-fingerprint'
const self: SignoffIdentity = { didKey: wallet.didKey, emails: ['alice@example.com'], rootFingerprint: ROOT }
const NOW = Date.parse('2026-12-10T12:00:00Z')
const iso = (offsetDays: number) => new Date(NOW + offsetDays * 86_400_000).toISOString().replace(/\.\d+Z$/, 'Z')
const SHOOT = 'urn:example:production:summer-shoot'

const CHALLENGE = Buffer.alloc(32, 1).toString('base64url')
const HASH = Buffer.alloc(32, 2).toString('base64url')
const thumbnail = { mediaType: 'image/jpeg', base64: Buffer.from([0xff, 0xd8, 0xff]).toString('base64') }
const STATUS_ISSUER = 'did:web:did-tron.example:status'
const statusEntry = (index: string) => ({
  statusListCredential: 'https://did-tron.example/status/delegations-1',
  statusListIndex: index,
  statusListIssuer: STATUS_ISSUER,
})
const CONTEXTS = [
  'https://www.w3.org/ns/credentials/v2',
  'https://cawg.io/delegation/v1',
  'https://cawg.io/delegation/status/v3',
]

/** A did:web document with one key. */
const didDocument = (id: string, key: { didKey: string }) => ({
  id,
  assertionMethod: [
    { id: `${id}#key-1`, type: 'JsonWebKey2020', controller: id, publicKeyJwk: ed25519Jwk(key.didKey) },
  ],
})
const statusKey = newKey('status')
const documents: Record<string, Json> = {
  'did:web:did-tron.example': didDocument('did:web:did-tron.example', requester),
  [STATUS_ISSUER]: didDocument(STATUS_ISSUER, statusKey),
}
const trust: Trust = {
  resolveDid: async (did) => {
    if (!documents[did]) throw new Error(`no ${did}`)
    return documents[did]
  },
  certificateStatus: async () => 'active',
  credentialStatus: async () => 'active',
}

const base: SignoffRequest = {
  id: 'req-1',
  parentThreadId: 'inv-1',
  expiresAt: NOW + 60_000,
  mode: 'direct',
  purpose: 'Confirm you are the photographer of this image',
  requesterDid: 'did:web:did-tron.example',
  challenge: CHALLENGE,
  asset: { format: 'image/jpeg', sha256: HASH, thumbnail: '#thumb' },
  thumbnail,
  assertions: [{ label: 'c2pa.actions.v2', summary: 'Opened and signed off' }],
  role: ['cawg.creator'],
  x509: { accepted_roots: [ROOT], alg: ['Ed25519'] },
}

const salt = Buffer.alloc(32, 7).toString('base64')
const agreement = { fee: 100 }

async function consentCredential(subject: string, extra: Json = {}, terms: Json = { permittedUses: ['editorial'] }) {
  return addProof(
    {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential', 'ConsentCredential'],
      issuer: requester.didKey,
      credentialSubject: {
        id: subject,
        consent: terms,
        privateTermsDigest: { alg: 'sha256', digest: privateTermsDigest(salt, agreement) },
      },
      ...extra,
    },
    requester
  )
}

async function withConsent(request: SignoffRequest, consent: Json): Promise<SignoffRequest> {
  return {
    ...request,
    consentRef: '#consent',
    consent,
    agreement: { salt, agreement },
    assertions: [...request.assertions, { label: 'cawg.consent', summary: 'Consent: editorial' }],
  }
}

const check = (request: SignoffRequest, overrides: Partial<Trust> = {}) =>
  checkRequest(agentContext, request, self, { invitationId: 'inv-1', now: NOW, trust: { ...trust, ...overrides } })

async function expectRefusal(promise: Promise<unknown>, code: string, message?: string | RegExp) {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e
  )
  expect(error).toBeInstanceOf(SignoffRefusal)
  expect((error as SignoffRefusal).code).toBe(code)
  if (message) expect((error as SignoffRefusal).message).toMatch(message)
}

describe('a request that announces cawg.registry', () => {
  const announce = (content?: unknown) =>
    checkRequest(
      agentContext,
      { ...base, assertions: [...base.assertions, { label: 'cawg.registry', summary: 'A film', content }] },
      self,
      { invitationId: 'inv-1', now: NOW, trust }
    )

  test('passes with its content', async () => {
    await expect(announce({ registries: [{ url: 'https://films.example/f/1' }] })).resolves.toBeUndefined()
  })

  test.each([undefined, {}, { registries: [] }, { registries: [{}] }, { registries: [{ url: 'javascript:1' }] }])(
    'is refused with %j',
    async (content) => {
      await expect(announce(content)).rejects.toMatchObject({ code: SignoffProblem.payloadMismatch })
    }
  )
})

describe('every request', () => {
  test('a well-formed direct request passes', async () => {
    await expect(check(base)).resolves.toBeUndefined()
  })

  test('an unknown mode is refused', async () => {
    await expectRefusal(check({ ...base, mode: 'ica' }), SignoffProblem.unsupportedMode)
  })

  test('a direct request without an asset is refused', async () => {
    await expectRefusal(check({ ...base, asset: undefined }), SignoffProblem.payloadMismatch, /asset/)
  })

  test('an expired request is refused', async () => {
    await expectRefusal(check({ ...base, expiresAt: NOW - 1 }), SignoffProblem.expired)
  })

  test('a request for another invitation is refused', async () => {
    await expectRefusal(check({ ...base, parentThreadId: 'inv-2' }), SignoffProblem.payloadMismatch, /invitation/)
  })

  test('a requester that does not take Ed25519, or the wallet’s root, is refused', async () => {
    await expectRefusal(
      check({ ...base, x509: { accepted_roots: [ROOT], alg: ['ES256'] } }),
      SignoffProblem.untrustedCert
    )
    await expectRefusal(
      check({ ...base, x509: { accepted_roots: ['other'], alg: ['Ed25519'] } }),
      SignoffProblem.untrustedCert
    )
  })

  test('a request without a 32-byte challenge is refused', async () => {
    for (const challenge of ['', 'challenge-1', `${CHALLENGE}A`]) {
      await expectRefusal(check({ ...base, challenge }), SignoffProblem.invalidChallenge)
    }
  })

  test('an asset without a hash or thumbnail, or with anything else, is refused', async () => {
    for (const change of [{ sha256: 'abc' }, { thumbnail: undefined }, { title: 'clip.mp4' }]) {
      const asset = { ...base.asset, ...change } as SignoffRequest['asset']
      await expectRefusal(check({ ...base, asset }), SignoffProblem.payloadMismatch)
    }
    await expectRefusal(check({ ...base, thumbnail: undefined }), SignoffProblem.payloadMismatch, /thumbnail/)
  })

  test('a thumbnail over 256 KB is refused', async () => {
    const big = Buffer.alloc(256 * 1024 + 1).toString('base64')
    await expectRefusal(
      check({ ...base, thumbnail: { mediaType: 'image/jpeg', base64: big } }),
      SignoffProblem.tooLarge
    )
    const fits = Buffer.alloc(256 * 1024).toString('base64')
    await expect(check({ ...base, thumbnail: { mediaType: 'image/jpeg', base64: fits } })).resolves.toBeUndefined()
  })
})

describe('consent in direct mode', () => {
  test('consent for the certificate’s email, with the matching agreement, passes', async () => {
    await expect(
      check(await withConsent(base, await consentCredential('mailto:Alice@Example.com')))
    ).resolves.toBeUndefined()
  })

  test('consent for another email is refused with email-mismatch', async () => {
    await expectRefusal(
      check(await withConsent(base, await consentCredential('mailto:bob@example.com'))),
      SignoffProblem.emailMismatch
    )
  })

  test('an agreement that does not match privateTermsDigest is refused', async () => {
    const request = await withConsent(base, await consentCredential('mailto:alice@example.com'))
    await expectRefusal(
      check({ ...request, agreement: { salt, agreement: { fee: 1000 } } }),
      SignoffProblem.consentTampered,
      /privateTermsDigest/
    )
  })

  test('consent without a valid issuer proof is refused', async () => {
    const consent = await consentCredential('mailto:alice@example.com')
    const changed = { ...consent, credentialSubject: { ...(consent.credentialSubject as Json), extra: 1 } }
    await expectRefusal(check(await withConsent(base, changed)), SignoffProblem.consentTampered, /issuer proof/)
    const bySomeoneElse = await addProof({ ...consent, proof: undefined, issuer: requester.didKey }, stranger)
    await expectRefusal(check(await withConsent(base, bySomeoneElse)), SignoffProblem.consentTampered, /issuer proof/)
  })

  test('consent that is attached but not announced, or announced but not attached, is refused', async () => {
    const request = await withConsent(base, await consentCredential('mailto:alice@example.com'))
    await expectRefusal(check({ ...request, assertions: base.assertions }), SignoffProblem.consentTampered, /announced/)
    await expectRefusal(check({ ...request, consent: undefined }), SignoffProblem.consentTampered, /together/)
  })
})

describe('delegate mode', () => {
  const agent = newKey('agent')
  const delegate: SignoffRequest = {
    ...base,
    mode: 'delegate',
    asset: undefined,
    thumbnail: undefined,
    assertions: [],
    delegationRequest: {
      agent: agent.didKey,
      scope: { domain: 'asset', production: SHOOT, uses: ['editorial', 'social'] },
      valid_from: iso(0),
      valid_until: iso(30),
      status: statusEntry('4821'),
    },
  }
  const withDelegation = (change: Json) =>
    ({ ...delegate, delegationRequest: { ...delegate.delegationRequest, ...change } }) as SignoffRequest

  test('a well-formed delegate request passes', async () => {
    await expect(check(delegate)).resolves.toBeUndefined()
  })

  test('a window over 31 days, inverted, or already over is refused', async () => {
    await expectRefusal(check(withDelegation({ valid_until: iso(32) })), SignoffProblem.delegationInvalid, /31 days/)
    await expectRefusal(check(withDelegation({ valid_until: iso(-1) })), SignoffProblem.delegationInvalid, /31 days/)
    await expectRefusal(
      check(withDelegation({ valid_from: iso(-10), valid_until: iso(-1) })),
      SignoffProblem.delegationInvalid,
      /ended/
    )
  })

  test('a malformed scope is refused', async () => {
    const scope = delegate.delegationRequest!.scope
    for (const bad of [
      { ...scope, domain: 'everything' },
      { ...scope, production: 'summer shoot' },
      { ...scope, uses: [] },
      { ...scope, uses: ['editorial', 'editorial'] },
      { ...scope, uses: [' editorial'] },
    ]) {
      await expectRefusal(check(withDelegation({ scope: bad })), SignoffProblem.delegationInvalid)
    }
  })

  test('a delegate request carrying an asset or consent is refused', async () => {
    await expectRefusal(check({ ...delegate, asset: base.asset }), SignoffProblem.delegationInvalid, /asset or consent/)
    await expectRefusal(
      check({ ...delegate, consentRef: '#consent', consent: {} }),
      SignoffProblem.delegationInvalid,
      /asset or consent/
    )
  })

  test('an agent that is not an Ed25519 did:key, or a bad status entry, is refused', async () => {
    await expectRefusal(
      check(withDelegation({ agent: 'did:web:agent.example' })),
      SignoffProblem.delegationInvalid,
      /agent/
    )
    await expectRefusal(
      check(withDelegation({ status: { ...statusEntry('1'), statusListCredential: 'ftp://x' } })),
      SignoffProblem.delegationInvalid,
      /status/
    )
  })

  test('the status list must have an authority of its own, on the requester’s host', async () => {
    const { statusListIssuer, ...without } = statusEntry('1')
    await expectRefusal(check(withDelegation({ status: without })), SignoffProblem.delegationInvalid, /statusListIssuer/)
    const elsewhere = { ...statusEntry('1'), statusListIssuer: statusListIssuer.replace('did-tron', 'elsewhere') }
    await expectRefusal(check(withDelegation({ status: elsewhere })), SignoffProblem.statusUnavailable)
    // The requester's own key must not be able to sign the list
    const shared: Record<string, Json> = { ...documents, [STATUS_ISSUER]: didDocument(STATUS_ISSUER, requester) }
    await expectRefusal(check(delegate, { resolveDid: async (did) => shared[did] }), SignoffProblem.statusUnavailable)
    const down = async () => {
      throw new Error('offline')
    }
    await expectRefusal(check(delegate, { resolveDid: down }), SignoffProblem.statusUnavailable)
  })

  test('the delegation credential is exactly the request, with the id, issuer, principal and evidence filled in', async () => {
    const credential = await issueDelegation(delegate, wallet, 'alice@example.com')
    const { proof, id, ...rest } = credential
    expect(id).toMatch(/^urn:uuid:[0-9a-f-]{36}$/)
    expect(rest).toEqual({
      '@context': CONTEXTS,
      type: ['VerifiableCredential', 'CawgDelegationCredential'],
      issuer: wallet.didKey,
      validFrom: iso(0),
      validUntil: iso(30),
      credentialSubject: {
        id: agent.didKey,
        principal: 'mailto:alice@example.com',
        scope: { domain: 'asset', production: SHOOT, uses: ['editorial', 'social'] },
        onwardDelegation: false,
      },
      credentialStatus: {
        id: 'https://did-tron.example/status/delegations-1#4821',
        type: 'BitstringStatusListEntry',
        statusPurpose: 'revocation',
        statusListCredential: 'https://did-tron.example/status/delegations-1',
        statusListIssuer: STATUS_ISSUER,
        statusListIndex: '4821',
      },
      evidence: [{ type: 'CawgSignoffRequest', request: 'req-1', challenge: CHALLENGE }],
    })
    expect(proof).toHaveLength(1)
    expect(await verifyProofs(agentContext, credential)).toEqual([{ signer: wallet.didKey, valid: true }])
  })

  test('the delegation in the ack is the one the wallet signed, with one proof by the agent added', async () => {
    const mine = await issueDelegation(delegate, wallet, 'alice@example.com')
    const countersigned = await addProof(mine, agent)
    const granted = (credential: Json) => checkGrantedDelegation(agentContext, credential, mine)
    await expect(granted(countersigned)).resolves.toBeUndefined()

    await expect(granted(mine)).rejects.toThrow('one proof by the agent')
    await expect(granted(await addProof(mine, stranger))).rejects.toThrow('not countersigned by its agent')
    await expect(granted(await addProof(countersigned, stranger))).rejects.toThrow('one proof by the agent')
    const another = await issueDelegation(delegate, wallet, 'alice@example.com')
    await expect(granted(await addProof(another, agent))).rejects.toThrow('not the one this wallet signed')
    await expect(granted({ ...countersigned, validUntil: iso(31) })).rejects.toThrow('not the one this wallet signed')
  })
})

describe('delegated mode (the wallet is the agent)', () => {
  const scope = { domain: 'asset', production: SHOOT, uses: ['editorial', 'social'] }
  const delegationFor = async (subject: Json = {}, extra: Json = {}, issuer = principal) =>
    addProof(await issuedBy(subject, extra, issuer), wallet)
  const issuedBy = (subject: Json = {}, extra: Json = {}, issuer = principal) =>
    addProof(
      {
        '@context': CONTEXTS,
        type: ['VerifiableCredential', 'CawgDelegationCredential'],
        id: 'urn:uuid:399cfd1a-2862-574f-9d64-53026fffb85b',
        issuer: principal.didKey,
        validFrom: iso(-1),
        validUntil: iso(20),
        credentialStatus: credentialStatusOf(statusEntry('1')),
        credentialSubject: {
          id: wallet.didKey,
          principal: 'mailto:p@example.com',
          scope,
          onwardDelegation: false,
          ...subject,
        },
        ...extra,
      },
      issuer
    )

  async function delegated(change: Partial<SignoffRequest> = {}, vc?: Json): Promise<SignoffRequest> {
    return {
      ...base,
      mode: 'delegated',
      assertions: [...base.assertions, { label: 'cawg.delegation', summary: 'Signed for p@example.com' }],
      delegationRequest: {
        agent: wallet.didKey,
        principal: 'mailto:p@example.com',
        scope: { domain: 'asset', production: SHOOT, uses: ['editorial'] },
        valid_from: iso(-1),
        valid_until: iso(20),
        status: statusEntry('1'),
      },
      delegation: vc ?? (await delegationFor()),
      ...change,
    }
  }

  test('a delegation to this agent, from the principal, valid now and covering the use, passes', async () => {
    await expect(check(await delegated())).resolves.toBeUndefined()
  })

  test('one that this agent has not accepted is refused', async () => {
    await expectRefusal(check(await delegated({}, await issuedBy())), SignoffProblem.delegationInvalid, /then by this agent/)
  })

  test('a revoked one, or one whose status nobody can tell, is refused', async () => {
    const request = await delegated()
    await expectRefusal(check(request, { credentialStatus: async () => 'revoked' }), SignoffProblem.delegationRevoked)
    await expectRefusal(check(request, { credentialStatus: async () => 'unknown' }), SignoffProblem.statusUnavailable)
  })

  test('one with another window or status entry than the request says is refused', async () => {
    const request = await delegated()
    for (const change of [{ valid_until: iso(19) }, { status: statusEntry('2') }]) {
      const delegationRequest = { ...request.delegationRequest!, ...change }
      await expectRefusal(check({ ...request, delegationRequest }), SignoffProblem.delegationInvalid)
    }
  })

  test('a delegation to another key is refused', async () => {
    await expectRefusal(
      check(await delegated({}, await delegationFor({ id: stranger.didKey }))),
      SignoffProblem.delegationInvalid,
      /not to this agent/
    )
  })

  test('a delegation from another principal is refused', async () => {
    const request = await delegated()
    await expectRefusal(
      check({ ...request, delegationRequest: { ...request.delegationRequest!, principal: 'mailto:q@example.com' } }),
      SignoffProblem.delegationInvalid,
      /another principal/
    )
  })

  test('onward delegation is refused', async () => {
    await expectRefusal(
      check(await delegated({}, await delegationFor({ onwardDelegation: true }))),
      SignoffProblem.delegationInvalid,
      /onward/
    )
  })

  test('proofs other than the issuer’s and this agent’s are refused', async () => {
    await expectRefusal(
      check(await delegated({}, await delegationFor({}, {}, stranger))),
      SignoffProblem.delegationInvalid,
      /signed by its issuer/
    )
    await expectRefusal(
      check(await delegated({}, await addProof(await delegationFor(), stranger))),
      SignoffProblem.delegationInvalid,
      /signed by its issuer/
    )
  })

  test('a delegation outside its window is refused', async () => {
    for (const [from, until] of [
      [1, 10],
      [-20, -1],
    ]) {
      const request = await delegated({}, await delegationFor({}, { validFrom: iso(from), validUntil: iso(until) }))
      const delegationRequest = { ...request.delegationRequest!, valid_from: iso(from), valid_until: iso(until) }
      await expectRefusal(check({ ...request, delegationRequest }), SignoffProblem.delegationInvalid, /not valid now/)
    }
  })

  test('a use, production or domain outside the scope is refused with out-of-scope', async () => {
    const request = await delegated()
    for (const asked of [
      { domain: 'asset', production: SHOOT, uses: ['advertising'] },
      { domain: 'asset', production: 'urn:example:production:other', uses: ['editorial'] },
      { domain: 'identity', production: SHOOT, uses: ['editorial'] },
    ]) {
      await expectRefusal(
        check({ ...request, delegationRequest: { ...request.delegationRequest!, scope: asked } }),
        SignoffProblem.outOfScope
      )
    }
  })

  test('cawg.delegation must be announced', async () => {
    await expectRefusal(
      check(await delegated({ assertions: base.assertions })),
      SignoffProblem.delegationInvalid,
      /announced/
    )
  })

  describe('consent under the delegation', () => {
    const consentUnder = async (subject: string, delegation: Json, uses: string[]) =>
      consentCredential(
        subject,
        { evidence: [{ type: 'DelegationEvidence', delegationCredential: delegation }] },
        { permittedUses: uses }
      )

    test('consent for the principal, with the delegation as evidence and uses in scope, passes', async () => {
      const vc = await delegationFor()
      const request = await withConsent(
        await delegated({}, vc),
        await consentUnder('mailto:p@example.com', vc, ['editorial'])
      )
      await expect(check(request)).resolves.toBeUndefined()
    })

    test('consent for someone other than the principal is refused', async () => {
      const vc = await delegationFor()
      const request = await withConsent(
        await delegated({}, vc),
        await consentUnder('mailto:alice@example.com', vc, ['editorial'])
      )
      await expectRefusal(check(request), SignoffProblem.emailMismatch, /principal/)
    })

    test('consent without the delegation as evidence, or with a delegation to another agent, is refused', async () => {
      const vc = await delegationFor()
      const noEvidence = await withConsent(await delegated({}, vc), await consentCredential('mailto:p@example.com'))
      await expectRefusal(check(noEvidence), SignoffProblem.consentTampered, /evidence/)
      const other = await delegationFor({ id: stranger.didKey })
      const wrong = await withConsent(
        await delegated({}, vc),
        await consentUnder('mailto:p@example.com', other, ['editorial'])
      )
      await expectRefusal(check(wrong), SignoffProblem.consentTampered, /not a delegation to this agent/)
    })

    test('consent allowing more than the delegation is refused with out-of-scope', async () => {
      const vc = await delegationFor()
      const request = await withConsent(
        await delegated({}, vc),
        await consentUnder('mailto:p@example.com', vc, ['editorial', 'advertising'])
      )
      await expectRefusal(check(request), SignoffProblem.outOfScope)
    })
  })
})

describe('consentUses', () => {
  test('permittedUses, plus aiTraining and digitalReplica when allowed', () => {
    expect(
      consentUses({
        credentialSubject: {
          consent: { permittedUses: ['editorial'], aiTraining: 'allowed', digitalReplica: 'notAllowed' },
        },
      })
    ).toEqual(['editorial', 'aiTraining'])
  })
})

describe('chooseCertificate', () => {
  const cert = (didKey: string, email: string, extra: Partial<CawgCertificate> = {}): CawgCertificate => ({
    serial: didKey,
    chainPem: '',
    keyId: didKey,
    didKey,
    email,
    notAfter: '2099-01-01T00:00:00Z',
    method: 'email-code',
    rootFingerprint: ROOT,
    issuedAt: '2026-12-01T00:00:00Z',
    ...extra,
  })
  const alice = cert('did:key:alice', 'alice@example.com')
  const agentCert = cert('did:key:agent', 'agent@example.com')
  const expired = cert('did:key:old', 'alice@example.com', { notAfter: '2020-01-01T00:00:00Z' })
  const otherRoot = cert('did:key:other', 'alice@example.com', { rootFingerprint: 'other' })

  test('only in-date certificates under an accepted root', () => {
    expect(chooseCertificate(base, [expired, otherRoot])).toBeUndefined()
    expect(chooseCertificate(base, [expired, otherRoot, alice])).toBe(alice)
  })

  test('in delegated mode, the certificate for the delegation’s agent key', () => {
    const request = { ...base, mode: 'delegated', delegation: { credentialSubject: { id: 'did:key:agent' } } }
    expect(chooseCertificate(request, [alice, agentCert])).toBe(agentCert)
    expect(
      chooseCertificate({ ...request, delegation: { credentialSubject: { id: 'did:key:nobody' } } }, [alice])
    ).toBeUndefined()
  })

  test('with consent in direct mode, the certificate naming the consent’s subject', () => {
    const bob = cert('did:key:bob', 'bob@example.com')
    const request = { ...base, consent: { credentialSubject: { id: 'mailto:bob@example.com' } } }
    expect(chooseCertificate(request, [alice, bob])).toBe(bob)
  })
})

describe('isSignoffInvitationUrl', () => {
  const url = (invitation: Json) =>
    `https://did-tron.example/didcomm?_oob=${Buffer.from(JSON.stringify(invitation)).toString('base64url')}`

  test('sign-off and delegate invitations are recognized', () => {
    expect(
      isSignoffInvitationUrl(
        url({ type: 'https://didcomm.org/out-of-band/2.0/invitation', body: { goal_code: 'cawg.signoff' } })
      )
    ).toBe(true)
    expect(
      isSignoffInvitationUrl(
        url({ type: 'https://didcomm.org/out-of-band/2.0/invitation', body: { goal_code: 'cawg.delegate' } })
      )
    ).toBe(true)
  })

  test('other invitations and other URLs are not', () => {
    expect(isSignoffInvitationUrl(url({ body: { goal_code: 'cawg.cert-enroll' } }))).toBe(false)
    expect(isSignoffInvitationUrl('https://example.com')).toBe(false)
    expect(isSignoffInvitationUrl('not a url')).toBe(false)
  })
})

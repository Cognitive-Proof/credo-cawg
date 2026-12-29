import { readFileSync } from 'node:fs'
import path from 'node:path'

import { type AgentContext, Kms, X509Api, X509Certificate, X509ValidationError } from '@credo-ts/core'

import {
  certificateFingerprint,
  CertificateChainError,
  certificatePolicies,
  checkIssueBody,
  checkIssuedChain,
  pemCertificates,
} from '../../src/cert-enroll/index.js'

// A chain ca-example-cawg issued to alice@example.com under did-com-o-tron's CAWG test root
const chainPem = readFileSync(path.join(__dirname, 'chain.pem'), 'utf8')
const [leafDer, rootDer] = pemCertificates(chainPem)
const leafJwk = X509Certificate.fromRawCertificate(leafDer).publicJwk
const acceptedRoots = [certificateFingerprint(rootDer)]

// Credo's chain validation, stubbed: certificates.ts does the CAWG-specific checks after it
const context = (validateCertificateChain: () => Promise<unknown>) =>
  ({
    dependencyManager: {
      resolve: (token: unknown) => {
        if (token === X509Api) return { validateCertificateChain }
        throw new Error('unexpected resolve')
      },
    },
  }) as unknown as AgentContext

const revocationFailure = (revocationStatus: Record<string, unknown>) => () =>
  Promise.reject(
    new X509ValidationError('Required revocation check failed', {
      isValid: false,
      validations: { chain: { isValid: true }, revocationStatus },
    } as never)
  )

const check = (validate: () => Promise<unknown>, publicJwk = leafJwk) =>
  checkIssuedChain(context(validate), chainPem, { publicJwk, email: 'alice@example.com', acceptedRoots })

describe('checkIssuedChain', () => {
  test('accepts a valid chain for the wallet key and email, and returns the root fingerprint', async () => {
    await expect(check(async () => ({}))).resolves.toBe(acceptedRoots[0])
  })

  test('refuses a chain from a root the wallet does not trust, without validating it', async () => {
    const validate = vi.fn(async () => ({}))
    await expect(
      checkIssuedChain(context(validate), chainPem, {
        publicJwk: leafJwk,
        email: 'alice@example.com',
        acceptedRoots: ['x'],
      })
    ).rejects.toThrow(CertificateChainError)
    expect(validate).not.toHaveBeenCalled()
  })

  test('refuses a chain whose certificate is on its CRL', async () => {
    await expect(check(revocationFailure({ isValid: false, isRevoked: true }))).rejects.toThrow(
      'The certificate chain is not valid'
    )
  })

  test('accepts a chain whose CRL could not be used, e.g. issued seconds ahead of this clock', async () => {
    await expect(
      check(revocationFailure({ isValid: false, error: new Error('CRL is not yet valid (thisUpdate: …)') }))
    ).resolves.toBe(acceptedRoots[0])
  })

  test('refuses a chain that fails any other check', async () => {
    await expect(check(() => Promise.reject(new Error('signature is not valid')))).rejects.toThrow(
      'The certificate chain is not valid: signature is not valid'
    )
  })

  test('refuses a certificate for another key or another email', async () => {
    const other = Kms.PublicJwk.fromPublicKey({ kty: 'OKP', crv: 'Ed25519', publicKey: new Uint8Array(32).fill(7) })
    await expect(check(async () => ({}), other)).rejects.toThrow("not for this wallet's key")
    await expect(
      checkIssuedChain(
        context(async () => ({})),
        chainPem,
        { publicJwk: leafJwk, email: 'bob@example.com', acceptedRoots }
      )
    ).rejects.toThrow(CertificateChainError)
  })
})

test('the certificate policy the CA names is found, also when its OID is made from a UUID', () => {
  const leaf = X509Certificate.fromRawCertificate(leafDer)
  const [policy] = certificatePolicies(leaf)
  expect(policy).toMatch(/^2\.25\.\d{30,39}$/)
  const issue = {
    serial: leaf.data.serialNumber.toLowerCase().replace(/^0+/, ''),
    not_after: leaf.data.notAfter.toISOString().replace(/\.\d+Z$/, 'Z'),
  }
  // As OpenSSL prints it
  expect(() => checkIssueBody(leafDer, { ...issue, assurance: '2.25.9061689272360440753207303963379542560' })).not.toThrow()
  expect(() => checkIssueBody(leafDer, { ...issue, assurance: '2.25.1' })).toThrow('policy')
})

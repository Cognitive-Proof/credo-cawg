# credo-cawg

Two CAWG protocols over DIDComm v2, as [Credo](https://github.com/openwallet-foundation/credo-ts) modules: the wallet's
side of both, and the requester's side of a direct sign-off.

- **CAWG Certificate Enrollment 1.0**: the wallet makes an Ed25519 key, proves it holds it, and gets an X.509
  certificate from a CAWG certificate authority. It can answer with an emailed code or by having the person confirm
  the key's fingerprint on the CA's website.
- **CAWG Sign-off 1.0**: with that certificate, a person signs off on an asset (`direct`), grants an agent the right to
  sign for them (`delegate`), or the wallet signs as that agent (`delegated`). A service can also use it to ask for a
  `direct` sign-off.

It has no screens. It works in React Native and in Node: keys and signatures go through the agent's own key manager, and
certificates, grants and signed assets are kept in its generic records. The specifications are in
[did-com-o-tron](https://github.com/Cognitive-Proof/did-com-o-tron/tree/main/docs/protocols).

Not included: a certificate authority, asking for the `delegate` and `delegated` modes, building or reading C2PA
manifests, and showing or storing anything beyond the records above. These are drafts, so expect changes.

## Add it to an agent

Credo is a peer dependency, pinned to the prerelease it is tested with. The agent needs DIDComm v2
turned on, and a WebSocket outbound transport: a sign-off's later messages arrive on the socket the wallet opened.

```ts
import { CawgSignoffModule, CertEnrollModule } from '@cognitive-proof/credo-cawg'

const modules = {
  didcomm: new DidCommModule({ didcommVersions: ['v1', 'v2'] /* … */ }),
  cawgCertEnroll: new CertEnrollModule(),
  cawgSignoff: new CawgSignoffModule(),
}
```

`isCertEnrollInvitationUrl(url)` and `isSignoffInvitationUrl(url)` tell which exchange a scanned invitation starts.

## Get a certificate

```ts
import { CertEnrollment, findCawgCertificates } from '@cognitive-proof/credo-cawg'

const { enrollment, step } = await CertEnrollment.start(agent.context, {
  invitationUrl,
  email: 'person@example.com',
  acceptedRoots: [rootFingerprint], // base64url(SHA-256(DER)) of each CA root the wallet trusts
})
if (step.step === 'code') {
  const next = await enrollment.submitCode(codeThePersonTyped) // 'issued', or 'code' again with `retry`
} else if (step.step === 'confirm') {
  show(step.fingerprint) // the person compares it with the CA's website and confirms there
  await enrollment.waitForIssue()
}
await enrollment.close() // also after an error: removes the connection, and the key if it wasn't certified
const certificates = await findCawgCertificates(agent.context)
```

The issued chain is checked (the key, the email, the validity, the root) before it is acknowledged and stored; a chain
that fails is refused.

## Sign off

```ts
import { CawgSignoff, SignoffError } from '@cognitive-proof/credo-cawg'

const signoff = await CawgSignoff.start(agent.context, { invitationUrl }) // throws SignoffError if the wallet refuses
show(signoff.mode, signoff.request) // what is asked, in full: the person decides on this
const outcome = await signoff.approve() // or signoff.decline()
```

`CawgSignoff` checks what the requester sends at each step, including the exact bytes it is asked to sign. It cannot check
that the person understood: show the whole request before calling `approve`.

Grants stay active after the exchange. `findGrants(context)` lists them, `revokeGrant(context, grantId)` revokes one, and
the agent emits `SIGNOFF_GRANT_CHANGED_EVENT` when one is used or revoked. `findSignedAssets(context)` lists what the
wallet signed.

When the request announces a `cawg.registry` assertion, show the URLs in it: `registryUrls(assertion.content)`. The wallet
refuses a request that announces one without its content, and before it signs it checks that the assertion's bytes hash to
what it is signing and say what the person was shown.

## Ask for a sign-off

A service that signs C2PA manifests asks a person's wallet for the CAWG identity assertion's signature. Its agent needs
DIDComm v2, a WebSocket inbound transport that wallets can reach (`DidCommWsInboundTransport` from `@credo-ts/node`), and
`autoCreateConnectionOnFirstMessage`.

```ts
import { CawgSignoffRequester, CawgSignoffRequesterModule } from '@cognitive-proof/credo-cawg'

const modules = { didcomm, cawgSignoffRequester: new CawgSignoffRequesterModule() }

const signoff = await CawgSignoffRequester.create(agent.context, {
  label: 'Film Registry',
  goal: 'Sign a video',
  domain: 'https://films.example/sign-off', // where the invitation's URL points
  purpose: 'Sign clip.mp4 as “Tide Lines”',
  requesterDid: 'did:web:films.example',
  // Signs the request: an Ed25519 key that the did:web document lists under `assertionMethod`
  requesterKey: { kid: 'did:web:films.example#key-1', sign: async (data) => crypto.sign(null, data, privateKey) },
  asset: { format: 'video/mp4', sha256, title: 'clip.mp4' },
  assertions: [
    { label: 'c2pa.actions.v2', summary: 'Opened' },
    { label: 'cawg.registry', summary: 'Belongs to a film', content: registryAssertion },
  ],
  role: ['cawg.creator'],
  acceptedRoots, // the CAWG roots, DER
})
showQrCode(signoff.invitationUrl)
try {
  await signoff.connected()
  const signer = await signoff.consent() // who approved: certificate chain, public key, emails
  // In the C2PA library's callback, with its COSE Sig_structure and the bytes of each assertion that has `content`:
  const signature = await signoff.sign(toBeSigned, { 'cawg.registry': assertionBytes })
  // Validate the signed file, then:
  await signoff.ack({ asset, manifestLabel, identity })
} catch (error) {
  await signoff.fail(error) // tells the wallet
}
```

With `requesterKey` the request carries a `requester-proof`, so that a wallet can check who asks; without it, Open Wallet
warns that this isn't proven. The wallet in this package doesn't check the proof yet.

An exchange is kept in memory, and its messages go over the WebSocket the wallet opened, so it runs in one process from
start to end. The wallet's certificate is checked (its root, validity, revocation, key and usage) and so is every
signature; validating the finished file is the service's.

## Develop

```sh
npm install
npm run typecheck
npm test
npm run build
```

The tests here cover the messages, the checks and the credentials with a key manager made in the test, and whole direct
sign-offs between this package's requester and wallet over a WebSocket. Exchanges against a real certificate authority
and did-com-o-tron run in Bifold's `e2e/didcomm-v2`.

## Install and release

The package is private, on GitHub Packages. In the project that uses it, put this in `.npmrc`, with a GitHub token that
has `read:packages` in `NODE_AUTH_TOKEN`:

```ini
@cognitive-proof:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}
```

To release: `npm version <version>` and push the commit and its tag. The workflow tests it, publishes it, and installs
what was published. A version with a `-` in it gets the `next` tag instead of `latest`.

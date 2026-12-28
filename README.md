# credo-cawg

Two CAWG protocols over DIDComm v2, as [Credo](https://github.com/openwallet-foundation/credo-ts) modules: the wallet's
side of both, and the requester's side of a direct sign-off. It speaks **draft revision 3** (27 December 2026), which
earlier drafts, and versions of this package before 0.4.0, can't talk to.

- **CAWG Certificate Enrollment 1.0**: the wallet makes an Ed25519 key, proves it holds it, and gets an X.509
  certificate from a CAWG certificate authority. It can answer with an emailed code or by having the person confirm
  the key's fingerprint on the CA's website.
- **CAWG Sign-off 1.0**: with that certificate, a person signs off on an asset (`direct`), grants an agent the right to
  sign for them (`delegate`), or the wallet becomes that agent (`accept`) and signs as it
  (`delegated`). A service can also use it to ask for a
  `direct` sign-off.

It has no screens. It works in React Native and in Node: keys and signatures go through the agent's own key manager, and
certificates, grants and signed assets are kept in its generic records. The specifications are in
[did-com-o-tron](https://github.com/Cognitive-Proof/did-com-o-tron/tree/main/docs/protocols).

Not included: a certificate authority, asking for the other modes than `direct`, building or reading C2PA manifests, and
showing or storing anything beyond the records above. These are drafts, so expect changes.

Of revision 3 itself, this package does not do:

- certificate renewal and revocation (by the wallet, or the CA's notice), and the `presentation` and `did-web` proofings;
- the `identify` and `cosign` modes, ZCAP delegations and `withdraw`: a request for one is refused as `unsupported-mode`;
- the assurance levels above `preview`: the wallet checks what it signs, but not the asset file itself, so
  `signoff.assurance` is always `preview`, and the wallet must say so;
- recovery: messages are not sent again after a lost connection or a restart, except that a repeated `sign-request` within
  the exchange gets the same answer. A grant is kept while its agent has yet to accept it.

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

All three modules (`CawgSignoffRequesterModule` too) take `{ trust }`, to replace how DIDs are resolved and status is
checked. By default they fetch over HTTPS, each time: the did:web document of the requester or CA, certificates' CRLs, and
delegations' status lists. What can't be fetched or verified is refused, never let through. So a certificate used to sign
off needs a CRL distribution point. `CawgSignoffModule` also takes `trustedRoots`, the fingerprints of CAWG roots to trust
for a principal's certificate besides those of the wallet's own.

`isCertEnrollInvitationUrl(url)` and `isSignoffInvitationUrl(url)` tell which exchange a scanned invitation starts.

## Get a certificate

```ts
import { CertEnrollment, findCawgCertificates } from '@cognitive-proof/credo-cawg'

const started = await CertEnrollment.start(agent.context, {
  invitationUrl,
  email: 'person@example.com',
  acceptedRoots: [rootFingerprint], // base64url(SHA-256(DER)) of each CA root the wallet trusts
  trustedCas: ['did:web:ca.example'], // CAs to go on with without asking the person
})
const { enrollment } = started
let { step } = started
if (step.step === 'approve-ca') {
  // The CA proved it is `step.ca`, but it isn't in `trustedCas`
  if (await ask(step.ca)) step = await enrollment.approveCa()
}
if (step.step === 'code') {
  // Beside the code field, show step.ca and step.fingerprint: the person confirms that the email names the same two
  step = await enrollment.submitCode(codeThePersonTyped, { matchesEmail: true }) // 'issued', or 'code' with `retry`
} else if (step.step === 'confirm') {
  show(step.ca, step.fingerprint) // the person compares it with the CA's website and confirms there
  step = await enrollment.waitForIssue()
}
await enrollment.close() // also after an error: removes the connection, and the key if it wasn't certified
const certificates = await findCawgCertificates(agent.context)
```

If the email names another CA or fingerprint, somebody else may be asking for a certificate with the person's address: call
`enrollment.decline()`, then `close()`.

The issued chain is checked (the key, the email, the validity, the root) before it is acknowledged and stored; a chain
that fails is refused.

## Sign off

```ts
import { CawgSignoff, SignoffError } from '@cognitive-proof/credo-cawg'

const signoff = await CawgSignoff.start(agent.context, { invitationUrl }) // throws SignoffError if the wallet refuses
show(signoff.requester, signoff.mode, signoff.request, signoff.assurance) // what is asked, in full: the person decides on this
const outcome = await signoff.approve() // or signoff.decline()
```

`signoff.requester` is the domain that asks, proved by a key of its did:web. A request without that proof is refused. For
a `delegate` request, also show `signoff.grantUsableUntil`: the grant ends with the wallet's certificate, if that is first.

`CawgSignoff` checks what the requester sends at each step, including the exact bytes it is asked to sign. It cannot check
that the person understood: show the whole request before calling `approve`.

When the agent of a grant is another wallet, `approve` can end with `{ status: 'pending', grant }`. The grant becomes active
when that agent accepts it, days later perhaps. The wallet hears of it over the connection to the requester, which the
module opens again when the agent starts.

Grants stay active after the exchange. `findGrants(context)` lists them, `revokeGrant(context, grantId)` revokes one, and
the agent emits `SIGNOFF_GRANT_CHANGED_EVENT` when one is
accepted, refused, used or revoked. `findSignedAssets(context)` lists what the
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
  asset: { format: 'video/mp4', sha256 }, // base64url, of the original file
  thumbnail, // a JPEG of at most 256 KB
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

The request carries a `requester-proof` by `requesterKey`, which is how a wallet knows who asks: it fetches the did:web
document and refuses a request it can't verify.

An exchange is kept in memory, and its messages go over the WebSocket the wallet opened, so it runs in one process from
start to end. The wallet's certificate is checked (its root, validity, revocation, key and usage) and so is every
signature; validating the finished file is the service's.

## From 0.3 to 0.4

- `CertEnrollment`: handle the `approve-ca` step, and pass `{ matchesEmail: true }` to `submitCode`. Fingerprints are now 16
  bytes in hex groups of four.
- `CawgSignoff`: the outcomes `pending` and `accepted` are new, and so are the grant statuses `pending` and `failed`.
- `CawgSignoffRequester`: `requesterKey` and `thumbnail` are required, and `asset.title` is gone.
- `checkSignerChain`, `checkRequest` and `attachProof` take other arguments, and `PRIOR_PROOF_ID` is gone.

## Develop

```sh
npm install
npm run typecheck
npm test
npm run build
```

The tests cover the messages, the checks and the credentials; whole exchanges over a WebSocket, between this package's
requester and wallet or against a peer the test plays; and the offline vectors of revision 3, copied to `test/vectors` from
did-com-o-tron's `docs/protocols/revision-3-vectors` (`requester-revoke.json` is its `revision-3-fixture.json`). Exchanges against a real certificate authority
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

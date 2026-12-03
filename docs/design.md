# effect-oidc design

An OpenID Connect provider (the server) made of Effect layers. The core is protocol rules only. Everything else, from a
grant type to a login page, is a folder that plugs into it and that an app can leave out.

## Decisions that rule out bugs

| Decision                                                                                                                                     | What it makes impossible                                                                                                                                |
| -------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A grant is one row and the only thing that changes. Codes and refresh tokens are immutable index entries that point at it.                   | A code redeemed twice, or tokens that survive a revocation: there is one compare-and-swap to win, and validity is computed from the grant on every use. |
| A refresh token carries the generation it was made for. It is live only while the grant is on that generation.                               | A rotated token that still works, or reuse that goes unnoticed.                                                                                         |
| Lifecycle rules are data: guarded clauses in a small expression language, run by one interpreter and translated to Z3 by the proofs package. | A proof about a model that differs from the code. The solver reads the same clauses the server runs.                                                    |
| Secrets are stored as SHA-256 hashes; the stored schemas have no field for a plaintext code or token.                                        | A leaked database handing out working tokens.                                                                                                           |
| The browser binding and the sign-in session are separate cookies; a sign-in always makes a new session token.                                | Session fixation, and finishing somebody else's interaction.                                                                                            |
| An authorization request is parsed in stages. Nothing is redirected until the client and redirect URI are both known good.                   | An open redirector.                                                                                                                                     |
| Core imports `effect` only, and not `effect/http`, `effect/http-api`, `effect/rpc` or `effect/sql`. Lint enforces it.                        | A protocol rule that only holds behind one server.                                                                                                      |
| Time is `Clock`, randomness is `SecureRandom`, hashing is `Digest`, signing is `effect/jose`.                                                | Flaky or untestable expiry, rotation and signing.                                                                                                       |

Encoding levels: shapes (ids, URIs, states, errors) are types. Rules over one value (a redirect URI, a scope token, an
S256 challenge) sit in the Schema that brands it. Totals (a grant's scopes, the metadata document, the set of routes) are
folds over contributions. Lifecycle rules are proved with Z3, and races with a Lean model replayed against the stores.

## Runtime dependencies

`effect` and `@effect/*` only, checked in CI over every shipped package. Built here because Effect has no equivalent:

| Module                        | Why                                                                                                                |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `rule/Rule`                   | guarded clauses that run in production and can be handed to a solver                                               |
| `endpoint/Parameters`         | OAuth parameter sets: no repeats, empty means absent                                                               |
| `identifier/Uris`             | issuers, redirect URIs and RFC 8252 matching                                                                       |
| `client/ClientAuthentication` | Basic credentials as RFC 6749 encodes them, and the registry of methods                                            |
| `storage/Records`             | a versioned record store with compare-and-swap, the one storage contract                                           |
| `sql/SqlRecords`              | that contract on any `effect/sql` client                                                                           |
| `storage/Outbox`              | messages that are delivered or given up on, never dropped                                                          |
| `pages`                       | the few HTML pages with forms, from `effect/http/Template`                                                         |
| `webauthn`                    | passkey registration and sign-in: CBOR, COSE keys, attestation and assertion checks over `effect/crypto/Signature` |
| `totp`                        | RFC 6238 codes over `effect/crypto/Mac`                                                                            |
| `smtp`                        | an SMTP client over Effect sockets, with TLS and authentication, for invites and sign-in links                     |
| `ldap`                        | BER and an LDAP v3 bind and search client over Effect sockets                                                      |
| `scim`                        | SCIM 2.0 provisioning of users and groups to clients                                                               |

Development only: `z3-solver` (proofs), Lean (the race model), vitest, tsgo, oxlint, oxfmt, moon, lefthook.

## Core

### Transport-free endpoints

An endpoint is a name, a default path and one Effect:

```ts
type Endpoint = {
  readonly name: EndpointName
  readonly path: string
  readonly handle: (call: Call) => Effect.Effect<Reply>
}
```

`Call` is a Schema: the parameters, the authorization credential, the browser's two tokens and any proofs an extension
asked for (a DPoP proof, a client certificate). `Reply` is a tagged union: `Json`, `Redirect`, `FormPost`, `Interact`,
`Page`, `Empty` and `Refused`, plus the browser tokens to set or clear. An adapter only turns its request into a `Call`
and a `Reply` into its response, so it holds no protocol rule. Each endpoint also exists as a typed service
(`TokenEndpoint.token(...)`) whose error channel is a union of `OAuthError` classes, one per registered error code.

### Features

A feature is a value. It has entries, each a name and a value for one slot: a grant type, an endpoint, a token rule. Two
features combine into one; the empty feature changes nothing; a name that is in a slot twice is a `DuplicateEntry`.
Combining is associative, and what a slot holds does not depend on the order of combining. An entry may have a place,
where being first means being preferred (response modes, client authentication methods, grant and response types); the
rest follow by name. These
are property tests of `feature/Feature`. The slots are listed in [Features](features.md).

A feature's layer makes the value and adds it, in one step, to the provider's one `Features`. Every read is of that
combined value. The first read of a slot closes it: an entry that comes later fails its layer with `AddedTooLate`, so a
list that was read half filled is a failure at start and not a feature that is missing. A layer gives a service named
after the feature, so a feature that relies on another asks for it and its type says so (the type test is beside `pairwise-subjects`).

Before, each feature appended to 18 registries, and an append was a read and then a write:

```ts
const current = yield * Ref.get(entries)
if (current.some(([taken]) => taken === name)) return yield * Effect.die(duplicate)
yield * Ref.set(entries, [...current, [name, entry]])
```

So a feature could be lost without a word: its layer was there and succeeded, and its endpoint, rule or grant was not.
Two hundred added at once by fibers that yield often left one. The test of that fails on the old code and passes
on this:

```ts
const added =
  yield *
  Ref.modify(state, (current) => {
    const result = whole(current, features)

    return [Result.map(result, ([feature]) => feature), next(current, result)]
  })
```

The other design is to have no shared cell at all: `Provider.layer(features)` takes the combined value and builds the
provider from it. It was tried, with three features:

```ts
type Feature<R> = {
  readonly tokenRules: Entries<Effect.Effect<TokenRule, never, Early | R>>
  readonly grantTypes: Entries<Effect.Effect<GrantType, never, Middle | R>>
  readonly endpoints: Entries<Effect.Effect<Endpoint, never, Late | R>>
}

Provider.layer([refresh, dpop, device]).pipe(Layer.provide(Devices.layer))
// Layer<..., ..., Authorization | Grants | TokenIssuer | ...>
```

and left, because the provider and its features need each other:

- The token issuer needs the token rules, and a grant type needs the token issuer. So entries come in three phases, and
  the author of a feature has to know which parts of the provider exist in which.
- `Authorization` asks the device feature what to do once a person agrees, and `Devices` calls `Authorization` to ask
  them. As a value that does not close: the last line above still needs an `Authorization`. Devices, approvals, logout
  and registration would each be cut in two, with the halves provided on either side of the provider.
- A feature with state of its own would no longer bring it: the one who composes would, in the right phase.
- The phases are not in the types unless a feature has three type parameters; with one, a grant type that asks for
  something too late fails when it is built.

With layers the cycle is closed by reading at the time of a request, features stay layers beside `Provider.layer`, and the
cell is reached only through `add` and `view`. What the value design would have ruled out by type (a duplicate, a late or
lost entry, an order that depends on who was built first) is ruled out by the one `modify`, the closing read and the
order that is in the value.

Provider-wide options are arguments of the layer. Per-client options are fields of the client's metadata, which the
extension decodes with its own Schema, so the core's `Client` never grows a field per extension. A setting is off until
the provider enables the layer and the client carries the field.

### Services to replace

`ClientRegistry`, `AccountProvider`, `KeyStore`, `Records` (grants, code index, refresh index, access tokens, sessions,
consents, interactions), `Interactions` (the headless login and consent contract), `ProviderConfig`. Each has an
in-memory or static layer, and the storage ones have a SQL layer.

### Grant lifecycle

```text
Grant   = { id, client, account, scopes, session?, redirectUri, challenge?, issuedAt,
            status: Active | Revoked, code: Unused | Redeemed, generation: n }
Code    = hash -> grant, expiresAt                 (never changes)
Refresh = hash -> grant, generation, expiresAt     (never changes)
Access  = hash -> grant, scopes, expiresAt         (deleted when revoked)
```

| Event               | Allowed when                                                                             | Result                         |
| ------------------- | ---------------------------------------------------------------------------------------- | ------------------------------ |
| redeem              | grant active, code unused, not expired, same client, same redirect URI, verifier matches | code redeemed                  |
| redeem again        | code already redeemed, same client, verifier matches                                     | grant revoked, `invalid_grant` |
| rotate              | grant active, generation equals the current one, not expired, same client                | generation + 1                 |
| rotate an old one   | generation below the current one, same client                                            | grant revoked, `invalid_grant` |
| revoke              | same client                                                                              | grant revoked                  |
| use an access token | grant active, not expired                                                                | allowed                        |

The rules are evaluated on a read and committed with one compare-and-swap on the grant. New index entries are written
only by the winner. A loser reads again and is judged again, which makes it a reuse.

### Proof

- `proofs` translates the clauses to Z3 and proves, for every state and input: one redemption, binding to client,
  redirect URI and verifier, no reuse after rotation, reuse revokes, a revoked grant issues nothing, nothing expired
  validates.
- `specs/endings` is a Lean model of endings that overlap with sign-ins. An account has a number that each ending raises,
  in one write; a sign-in carries the number from before it checked anything, and so do its sessions and grants; what
  carries an older number is refused wherever it is used. Its interleavings are replayed against each store too.
- `specs/held` is a Lean model of a held sign-in that overlaps with a sign-out, an ending or a newer one, replayed too.
- `specs/races` is a Lean model of read, decide, compare-and-swap with any number of requests. Its interleavings are
  exported as JSON and replayed against each store.
- Every Schema constructor has property tests.

### Security defaults

PKCE S256 required (a confidential client may be exempted by name, which the Basic OP plan needs), exact redirect URI
match, code lifetime 60 seconds, rotation on unless a client with a secret or key waives it, no implicit or hybrid response types, `iss` in every authorization
response (RFC 9207), no bearer token in a query string.

Native apps (RFC 8252) are core: public clients with `none`, S256 that cannot be waived, claimed https URIs,
private-use schemes containing a dot, and loopback IP redirects whose port is ignored in matching.

## Packages

One package is the provider, laid out to become a folder of `@effect/auth` beside `oauth`. Its folders are subjects: the
core's, then one per feature. A folder's public modules are listed one by one in `exports`; what is in `internal` cannot be
imported from outside, and lint keeps the folders out of each other's. `src/internal` is what several core folders share.
The core imports no feature.

It depends on `effect` alone, and that is tested. The adapters (`http`, `http-api`, `rpc`, `sql`, `pages`) need nothing but
`effect/http`, `effect/http-api`, `effect/rpc` and `effect/sql`, so they are folders with entries of their own and cost
nothing until they are imported; packages of their own would add a version to keep in step and take no dependency away.

`outgoing` is in the provider though a guard for calls to addresses a stranger names is nothing of OpenID Connect. The
provider must never make such a call without it, and as a package it would be a second dependency. It can be given to
anything else as an `HttpClient` (`Outgoing.layerClient`), which is how SCIM gets it.

Certificates are the other way round: reading X.509 is `x509`, over `ber`, and the provider's `client-certificates` asks for
a reader (`Certificates.layer(read)`).

What knows nothing of OpenID Connect is alone: `smtp`, `ldap`, `scim`, `ip-location`, `ber`, `x509`, `webauthn`, `totp`.
`passkeys` joins `webauthn` to the provider's records. `lint`, `proofs` and `end-to-end` are not shipped.

### Tests

A folder's tests are beside its modules, and it reaches 100% of lines and branches from those alone: `tools/subjects.ts`
runs each folder by itself with its own coverage, so a test of logout cannot cover a line of the token endpoint. They
use layers of their own: the folder's service, the few it stands on, and `Layer.mock` for the rest. `src/testing` has what
they share (samples, records that fail when told, a receiver of requests); nothing but tests may import it, so it makes
no import cycle. Every store passes the same contract, `storage/testing/Contract`.

`Provider.ts` has no test of its own: it only puts layers together, and whether they fit is what `packages/end-to-end`
asks, with whole providers behind HTTP. That package also has the replay of the Lean model against three stores, and
the few cases that are about several features at once. Its names say what is promised, not which module keeps it.

`PACKAGE=provider SUBJECT=grant bun run mutate` changes a folder's code one place at a time and runs that folder's tests
against each change (Stryker). The other packages need no `SUBJECT`: `PACKAGE=totp bun run mutate`. It is run by hand,
not in CI, and changed strings do not count. It has been run over every folder and package except `Provider.ts`,
`testing` and `proofs`. Most of what it found was a missing test or code that did nothing, and is dealt with so. Scores are 82 to 100%, but
for `rpc` (77%) and `http-api` (50%), which are declarations of what is sent. Much of what still passes does the same either way (a branch the types ask for, a check another
repeats), or is a log line, an error's cause, a schema's field, a limit off by one or how long a record is kept past its
use. What is left has not been proved harmless one by one.

### Names

Imported as `@effect-oidc/` and the name.

| Before                                            | After                                                 |
| ------------------------------------------------- | ----------------------------------------------------- |
| `ber/Ber`                                         | `ber/Ber`                                             |
| `ciba/Approvers`                                  | `provider/approval/Approvers`                         |
| `ciba/Backchannel`                                | `provider/approval/Backchannel`                       |
| `ciba/CibaGrant`                                  | `provider/approval/ApprovalGrant`                     |
| `ciba/Delivery`                                   | internal                                              |
| `ciba/Pings`                                      | internal                                              |
| `ciba/Pushes`                                     | internal                                              |
| `ciba/Requests`                                   | internal                                              |
| `client-assertion/ClientAssertion`                | `provider/client-assertion/ClientAssertion`           |
| `client-documents/Assertions`                     | `provider/client-documents/Assertions`                |
| `client-documents/ClientDocuments`                | `provider/client-documents/ClientDocuments`           |
| `client-documents/ClientJwt`                      | `provider/client-documents/ClientJwt`                 |
| `client-documents/ClientKeys`                     | `provider/client-documents/ClientKeys`                |
| `core/AccessTokenFormats`                         | `provider/token/AccessTokenFormats`                   |
| `core/AccountProvider`                            | `provider/account/AccountProvider`                    |
| `core/Authorization`                              | `provider/authorization/Authorization`                |
| `core/AuthorizationEndpoint`                      | `provider/authorization/AuthorizationEndpoint`        |
| `core/AuthorizationRequest`                       | `provider/authorization/AuthorizationRequest`         |
| `core/Claims`                                     | `provider/account/Claims`                             |
| `core/Client`                                     | `provider/client/Client`                              |
| `core/ClientAuthentication`                       | `provider/client/ClientAuthentication`                |
| `core/ClientDemands`                              | internal                                              |
| `core/ClientLifetimes`                            | internal                                              |
| `core/ClientRegistry`                             | `provider/client/ClientRegistry`                      |
| `core/Confirmations`                              | `provider/token/Confirmations`                        |
| `core/Consents`                                   | `provider/interaction/Consents`                       |
| `core/Continuations`                              | `provider/authorization/Continuations`                |
| `core/Discovery`                                  | `provider/discovery/Discovery`                        |
| `core/Endpoint`                                   | `provider/endpoint/Endpoint`                          |
| `core/Grant`                                      | `provider/grant/Grant`                                |
| `core/Grants`                                     | `provider/grant/Grants`                               |
| `core/Ids`                                        | `provider/identifier/Ids`                             |
| `core/IdTokens`                                   | `provider/token/IdTokens`                             |
| `core/Interaction`                                | `provider/interaction/Interaction`                    |
| `core/Interactions`                               | `provider/interaction/Interactions`                   |
| `core/KeyStore`                                   | `provider/keys/KeyStore`                              |
| `core/Lifecycle`                                  | `provider/grant/Lifecycle`                            |
| `core/MediaType`                                  | internal                                              |
| `core/OAuthError`                                 | `provider/endpoint/OAuthError`                        |
| `core/Outbox`                                     | `provider/storage/Outbox`                             |
| `core/Parameters`                                 | `provider/endpoint/Parameters`                        |
| `core/Provider`                                   | `provider/Provider`                                   |
| `core/ProviderConfig`                             | `provider/configuration/ProviderConfig`               |
| `core/Records`                                    | `provider/storage/Records`                            |
| `core/Registry`                                   | `provider/feature/Feature`                            |
| `core/RequestExtensions`                          | `provider/authorization/RequestExtensions`            |
| `core/RequestProofs`                              | `provider/authorization/RequestProofs`                |
| `core/RequestResolution`                          | `provider/authorization/RequestResolution`            |
| `core/ResponseMode`                               | `provider/authorization/ResponseMode`                 |
| `core/ResponseType`                               | `provider/authorization/ResponseType`                 |
| `core/Rule`                                       | `provider/rule/Rule`                                  |
| `core/Scopes`                                     | `provider/account/Scopes`                             |
| `core/Secrets`                                    | `provider/storage/Secrets`                            |
| `core/Sessions`                                   | `provider/session/Sessions`                           |
| `core/SignInPolicy`                               | internal                                              |
| `core/SpaceDelimited`                             | internal                                              |
| `core/Subjects`                                   | `provider/account/Subjects`                           |
| `core/Table`                                      | `provider/storage/Table`                              |
| `core/TokenEndpoint`                              | `provider/token/TokenEndpoint`                        |
| `core/TokenIssuer`                                | `provider/token/TokenIssuer`                          |
| `core/TokenRules`                                 | `provider/token/TokenRules`                           |
| `core/TokenSigner`                                | `provider/token/TokenSigner`                          |
| `core/Uris`                                       | `provider/identifier/Uris`                            |
| `core/UserInfoEndpoint`                           | `provider/account/UserInfoEndpoint`                   |
| `dpop/Dpop`                                       | `provider/key-bound-tokens/KeyBoundTokens`            |
| `dpop/Nonces`                                     | internal                                              |
| `dpop/Proofs`                                     | internal                                              |
| `fapi/Fapi`                                       | `provider/security-profile/SecurityProfile`           |
| `federated-credentials/FederatedCredentials`      | `provider/federated-credentials/FederatedCredentials` |
| `grant-authorization-code/AuthorizationCodeGrant` | `provider/authorization-code/AuthorizationCodeGrant`  |
| `grant-client-credentials/ClientCredentialsGrant` | `provider/client-credentials/ClientCredentialsGrant`  |
| `grant-device/DeviceGrant`                        | `provider/device/DeviceGrant`                         |
| `grant-device/DeviceLifecycle`                    | `provider/polling/PollingLifecycle`                   |
| `grant-device/Devices`                            | `provider/device/Devices`                             |
| `grant-device/Polling`                            | `provider/polling/Polling`                            |
| `grant-device/Waiting`                            | `provider/polling/Waiting`                            |
| `grant-refresh-token/RefreshTokenGrant`           | `provider/refresh-token/RefreshTokenGrant`            |
| `grant-token-exchange/TokenExchangeGrant`         | `provider/token-exchange/TokenExchangeGrant`          |
| `http-api/OidcApi`                                | `provider/http-api/OidcApi`                           |
| `http/BrowserCookies`                             | `provider/http/BrowserCookies`                        |
| `http/CrossOrigin`                                | internal                                              |
| `http/Html`                                       | `provider/http/Html`                                  |
| `http/HttpEndpoints`                              | `provider/http/HttpEndpoints`                         |
| `http/HttpOptions`                                | `provider/http/HttpOptions`                           |
| `http/Replies`                                    | `provider/http/Replies`                               |
| `http/Scripts`                                    | internal                                              |
| `implicit/Implicit`                               | `provider/implicit/Implicit`                          |
| `introspection/IntrospectionEndpoint`             | `provider/introspection/IntrospectionEndpoint`        |
| `ip-location/Locations`                           | `ip-location/Locations`                               |
| `ip-location/Mmdb`                                | `ip-location/Mmdb`                                    |
| `jarm/Jarm`                                       | `provider/signed-responses/SignedResponses`           |
| `jwt-access-token/JwtAccessToken`                 | `provider/jwt-access-token/JwtAccessToken`            |
| `keys-rotating/KeySchedule`                       | `provider/rotating-keys/KeySchedule`                  |
| `keys-rotating/RotatingKeys`                      | `provider/rotating-keys/RotatingKeys`                 |
| `ldap/Connection`                                 | `ldap/Connection`                                     |
| `ldap/Directory`                                  | `ldap/Directory`                                      |
| `ldap/Filter`                                     | `ldap/Filter`                                         |
| `logout-backchannel/BackChannelLogout`            | `provider/back-channel-logout/BackChannelLogout`      |
| `logout-backchannel/LogoutTokens`                 | internal                                              |
| `logout-backchannel/Outbox`                       | internal                                              |
| `logout/EndSessionEndpoint`                       | `provider/logout/EndSessionEndpoint`                  |
| `logout-frontchannel/FrontChannelLogout`          | `provider/front-channel-logout/FrontChannelLogout`    |
| `logout/Logout`                                   | `provider/logout/Logout`                              |
| `logout/LogoutClient`                             | internal                                              |
| `mtls/Certificate`                                | `x509/Certificate`                                    |
| `mtls/Mtls`                                       | `provider/client-certificates/ClientCertificates`     |
| `outgoing/Connector`                              | `provider/outgoing/Connector`                         |
| `outgoing/Hosts`                                  | internal                                              |
| `outgoing/Networks`                               | `provider/outgoing/Networks`                          |
| `outgoing/Outgoing`                               | `provider/outgoing/Outgoing`                          |
| `pairwise/Pairwise`                               | `provider/pairwise-subjects/PairwiseSubjects`         |
| `par/PushedRequests`                              | `provider/pushed-requests/PushedRequests`             |
| `rar/RichRequests`                                | `provider/rich-requests/RichRequests`                 |
| `registration/ClientMetadata`                     | `provider/client-registration/ClientMetadata`         |
| `registration/RegisteredClient`                   | `provider/client-registration/RegisteredClient`       |
| `registration/RegistrationEndpoint`               | `provider/client-registration/RegistrationEndpoint`   |
| `registration/Registrations`                      | `provider/client-registration/Registrations`          |
| `request-object/RequestObject`                    | `provider/signed-requests/SignedRequests`             |
| `resource-indicators/ResourceIndicators`          | `provider/resource-indicators/ResourceIndicators`     |
| `resource-indicators/Resources`                   | `provider/resource-indicators/Resources`              |
| `revocation/RevocationEndpoint`                   | `provider/revocation/RevocationEndpoint`              |
| `rpc/ClientRpcs`                                  | `provider/rpc/ClientRpcs`                             |
| `rpc/EndpointRpcs`                                | `provider/rpc/EndpointRpcs`                           |
| `rpc/KeyRpcs`                                     | `provider/rpc/KeyRpcs`                                |
| `rpc/SessionRpcs`                                 | `provider/rpc/SessionRpcs`                            |
| `scim/Provisioning`                               | `scim/Provisioning`                                   |
| `scim/Scim`                                       | `scim/Scim`                                           |
| `session-management/CheckSession`                 | `provider/session-management/CheckSession`            |
| `session-management/SessionManagement`            | `provider/session-management/SessionManagement`       |
| `smtp/Conversation`                               | `smtp/Conversation`                                   |
| `smtp/Mail`                                       | `smtp/Mail`                                           |
| `smtp/Mailer`                                     | `smtp/Mailer`                                         |
| `store-sql/SqlBackup`                             | `provider/sql/SqlBackup`                              |
| `store-sql/SqlRecords`                            | `provider/sql/SqlRecords`                             |
| `totp/Totp`                                       | `totp/Totp`                                           |
| `ui-default/ApprovalRoutes`                       | `provider/pages/ApprovalRoutes`                       |
| `ui-default/Authenticator`                        | `provider/pages/Authenticator`                        |
| `ui-default/DeviceRoutes`                         | `provider/pages/DeviceRoutes`                         |
| `ui-default/InteractionRoutes`                    | `provider/pages/InteractionRoutes`                    |
| `ui-default/LogoutRoutes`                         | `provider/pages/LogoutRoutes`                         |
| `ui-default/Pages`                                | `provider/pages/Pages`                                |
| `ui-default/Problems`                             | `provider/pages/Problems`                             |
| `ui-default/Shell`                                | `provider/pages/Shell`                                |
| `ui-default/Theme`                                | `provider/pages/Theme`                                |
| `webauthn/AuthenticatorData`                      | `webauthn/AuthenticatorData`                          |
| `webauthn/Cbor`                                   | `webauthn/Cbor`                                       |
| `webauthn/Ceremony`                               | `webauthn/Ceremony`                                   |
| `webauthn/CoseKey`                                | `webauthn/CoseKey`                                    |
| `webauthn/EcdsaSignature`                         | `webauthn/EcdsaSignature`                             |
| `webauthn/Ids`                                    | `webauthn/Ids`                                        |
| `webauthn/Passkeys`                               | `passkeys/Passkeys`                                   |

New: `account/Endings`, `client-certificates/Certificates`, `feature/Features`,
`held-sign-in`, `http/ClientAddress`, `http/NotFound`, `http/QuietTracer`, `interaction/SignInHolders`, `tries`, and `testing` with its modules, all of the provider.

Naming follows Effect-TS/effect #9884 (`Pkce`, `Oidc`, `layer` and `make`, `Redacted` secrets, reasons as literals),
which #11247 (`effect/oauth`) has replaced. The client in #11247 is the other half of an end-to-end test in
`apps/interop`, which is skipped until that is released: to run it against a checkout, set `EFFECT_OAUTH` to its
`packages/effect/src/oauth/index.ts`, and that test run loads all of Effect from the checkout, so its client and this
provider share one copy. Nothing here depends on it.

## Extensions and milestones

| Milestone | What                                   |
| --------- | -------------------------------------- |
| 1         | design, rules, proofs                  |
| 2         | core                                   |
| 3         | Basic OP                               |
| 4         | refresh, revocation, logout, Config OP |
| 5         | registration, Dynamic OP, RPC, SQL     |
| 6         | docs, plain image                      |
| 7         | the product                            |
| 8         | advanced requests                      |
| 9         | sender constraint and FAPI 2.0         |
| 10        | further grants                         |

| Extension                                  | Reference                     | Folder                 | Milestone |
| ------------------------------------------ | ----------------------------- | ---------------------- | --------- |
| Discovery                                  | OIDC Discovery 1.0, RFC 8414  | core                   | 2         |
| PKCE                                       | RFC 7636                      | core                   | 2         |
| Native apps                                | RFC 8252                      | core                   | 2         |
| Issuer identification                      | RFC 9207                      | core                   | 2         |
| Claims request parameter                   | OIDC Core 5.5                 | core                   | 2         |
| Form post response mode                    | OAuth Form Post               | core                   | 2         |
| Refresh tokens                             | RFC 6749                      | `refresh-token`        | 4         |
| Token revocation                           | RFC 7009                      | `revocation`           | 4         |
| Token introspection                        | RFC 7662                      | `introspection`        | 4         |
| RP-initiated logout                        | OIDC RP-Initiated Logout 1.0  | `logout`               | 4         |
| Back-channel logout                        | OIDC Back-Channel Logout 1.0  | `back-channel-logout`  | 4         |
| Front-channel logout                       | OIDC Front-Channel Logout 1.0 | `front-channel-logout` | 4         |
| Session management                         | OIDC Session Management 1.0   | `session-management`   | 4         |
| Implicit and hybrid responses              | OIDC Core 3.2, 3.3            | `implicit`             | 5         |
| Dynamic client registration                | OIDC Registration, RFC 7591   | `client-registration`  | 5         |
| Registration management                    | RFC 7592                      | `client-registration`  | 5         |
| private_key_jwt                            | RFC 7523                      | `client-assertion`     | 5         |
| Pairwise subject identifiers               | OIDC Core 8.1                 | `pairwise-subjects`    | 5         |
| Request objects and request_uri            | OIDC Core 6                   | `signed-requests`      | 5         |
| JAR                                        | RFC 9101                      | `signed-requests`      | 8         |
| PAR                                        | RFC 9126                      | `pushed-requests`      | 7         |
| JARM                                       | JARM 1.0                      | `signed-responses`     | 8         |
| Resource indicators                        | RFC 8707                      | `resource-indicators`  | 8         |
| JWT access tokens                          | RFC 9068                      | `jwt-access-token`     | 8         |
| Rich authorization requests                | RFC 9396                      | `rich-requests`        | 8         |
| DPoP                                       | RFC 9449                      | `key-bound-tokens`     | 9         |
| mTLS                                       | RFC 8705                      | `client-certificates`  | 9         |
| FAPI 2.0 Security Profile, Message Signing | FAPI 2.0                      | `security-profile`     | 9         |
| Device authorization grant                 | RFC 8628                      | `device`               | 7         |
| Token exchange                             | RFC 8693                      | `token-exchange`       | 10        |
| Client credentials                         | RFC 6749                      | `client-credentials`   | 7         |
| CIBA                                       | CIBA Core 1.0                 | `approval`             | 10        |

Every row outside the core is off unless its layer is provided. Logout, in all four forms, is also off per client until the
client's metadata carries the matching field; the shared session can be turned off too, which makes every
authorization ask for a sign-in.

## Library and product

The library is the provider and the packages beside it, under `packages/`. It is headless: `Interactions` is the contract, and an app may put any
front end before it, a single-page app included. `pages` is optional and covers only the pages that need a form:
sign in, consent, confirm logout, enter a device code, and errors. They are server-rendered HTML and CSS with no
framework and no client script, and each page is a function the app can replace.

The product is a separate app in this repo, under `apps/`. It uses the library through its public exports only, and
nothing under `packages/` imports from `apps/` or from any UI framework (lint and a dependency test enforce both).

## The product (milestone 7)

A complete self-hosted provider in a Docker image, to replace Pocket ID in a homelab. That move is the end test: every client
there signs in through it. It is one app, `apps/product`, and its admin and account pages are server-rendered
forms like the sign-in pages. Spar was the first choice, but it is not published, so it would have to be vendored; a form
needs no client script beyond the passkey one, keeps the strict content security policy, and is a pure function of the
request. The same actions are RPCs at `/api/rpc`, so a richer client can be added beside the pages: the rules live in two
services, `Administration` and `SelfService`, that both callers use. The plain image of milestone 6 is `apps/server`: no
admin, no product features.

A form's fields are read from and written to one list of pairs per entity, so a refused form comes back as it was typed.
A change needs the session cookie and proof that it came from the product's own pages: `Sec-Fetch-Site`, or `Origin`
where a script sends it, because `Referrer-Policy: no-referrer` hides the origin of a plain form.

| Area              | Matching Pocket ID                                                                                                                    | Beyond it                                                                       |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| Sign-in           | passkeys, email one-time links, admin one-time codes, device sign-in, sign-up links and open sign-up, first-run setup                 | optional password and TOTP, a required second factor per client, recovery codes |
| Users             | profile, picture, email verification, disable, custom claims, user groups, admin flag                                                 | several passkeys per person with names and last use                             |
| Account page      | passkeys, profile, API keys, apps allowed, own audit log                                                                              | active sessions, sign out everywhere, revoke one app                            |
| Clients           | secrets, redirect and logout URIs, logos with light and dark, allowed groups, PKCE, public clients, launch URL, federated credentials | secret rotation with an overlap, per-client lifetimes, a test sign-in preview   |
| Claims            | group claims, custom claims on users and groups, claim mapping                                                                        | a preview of the tokens a person would get                                      |
| Keys and sessions | signing key                                                                                                                           | rotation schedule, key list, every session with sign out                        |
| APIs              | scopes for resource servers                                                                                                           | resource indicators (milestone 8)                                               |
| Audit             | own and global log, sign-in emails, location                                                                                          | append-only, exportable, OpenTelemetry events                                   |
| Mail              | SMTP invites, sign-in links, notifications, test mail                                                                                 | an outbox with retries                                                          |
| Directory         | LDAP sync of users and groups, SCIM to clients                                                                                        | a dry run that shows what a sync would change                                   |
| Branding          | name, logo, background, accent colour                                                                                                 | tokens for colour and shape, light and dark, email theme, replaceable pages     |
| Operations        | environment overrides, health, backup and restore, OpenAPI, API keys, MCP                                                             | one-command import from Pocket ID                                               |

The import keeps client ids, secrets (they are hashed there with bcrypt, so verifying them needs a bcrypt check written
in Effect), users, groups and passkeys. A passkey belongs to its host name, so the move keeps the host.

The room for a person to prove themselves again is in the core question itself: an interaction that interrupts an
existing session carries whose session it is, so a page can say so.

## Certification

The suite (`openid/conformance-suite`, pinned) runs in Docker, in CI too, against `apps/conformance`. Targets, in order: Basic, RP-Initiated Logout, Back-Channel, Front-Channel, Session Management, Config, Dynamic, FAPI 2.0.
Results are committed under `conformance-results/`. A formal submission is a paid, signed declaration to the OpenID
Foundation; passing the suite comes first, and submitting is the owner's decision.

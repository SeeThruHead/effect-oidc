# Features

Everything here is in `@effect-oidc/provider`, a folder each, unless it says otherwise. `device/DeviceGrant` is imported as
`@effect-oidc/provider/device/DeviceGrant`.

Every feature is a layer beside `Provider.layer`. Leave it out and the feature is absent: no endpoint, no line in the
discovery document, no rule. Some are also off for each client until its metadata asks for them.

## For people signing in

| Feature                                                                          | Layer                                                                                                                                                                                   | A client's metadata                                                                     |
| -------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| Authorization codes                                                              | `authorization-code/AuthorizationCodeGrant`                                                                                                                                             | `authorization_code` in `grant_types`                                                   |
| Implicit and hybrid responses                                                    | `implicit/Implicit`, with the flows to allow                                                                                                                                            | `response_types`                                                                        |
| Refresh tokens                                                                   | `refresh-token/RefreshTokenGrant`                                                                                                                                                       | `refresh_token` in `grant_types`                                                        |
| Devices without a browser                                                        | `device/DeviceGrant`, and `pages/DeviceRoutes`                                                                                                                                          | `urn:ietf:params:oauth:grant-type:device_code` in `grant_types`                         |
| Signing in as steps for a front end of your own, what is asked as data           | `steps/StepFlow` with a `Checker` (`Checker.layerAuthenticator` uses your `Authenticator`), and `steps/StepRoutes` for `/api/v1/interactions` and its OpenAPI file                      |                                                                                         |
| Asking a person on their own device (CIBA)                                       | `approval/ApprovalGrant` with your `Approvers`, and `pages/ApprovalRoutes`; `push: true` to push tokens                                                                                 | `urn:openid:params:grant-type:ciba` in `grant_types`, `backchannel_token_delivery_mode` |
| Pushed requests                                                                  | `pushed-requests/PushedRequests`                                                                                                                                                        | `require_pushed_authorization_requests` to accept nothing else                          |
| Request objects                                                                  | `signed-requests/SignedRequests`                                                                                                                                                        | `jwks` or `jwks_uri`, `request_uris`                                                    |
| Only what was signed (RFC 9101)                                                  | the same, with `outside: "Ignored"`                                                                                                                                                     | `require_signed_request_object` to accept nothing else                                  |
| Signed authorization responses                                                   | `signed-responses/SignedResponses`                                                                                                                                                      | `authorization_signed_response_alg`                                                     |
| A different subject for each site                                                | `pairwise-subjects/PairwiseSubjects`                                                                                                                                                    | `subject_type`, `sector_identifier_uri`                                                 |
| Sign in again when the sign-in is old                                            | in core                                                                                                                                                                                 | `default_max_age`; the stricter of it and the request's counts                          |
| A sign-in that finishes after its request ran out is kept for the app's next one | `held-sign-in/HeldSignIn`                                                                                                                                                               | `initiate_login_uri`, where the person is sent                                          |
| Passkeys                                                                         | `passkeys/Passkeys`                                                                                                                                                                     |                                                                                         |
| One-time codes                                                                   | `totp/Totp`, plain functions                                                                                                                                                            |                                                                                         |
| Sign-in and consent pages                                                        | `pages`, with a `Theme` (palettes checked for contrast, type, radius, spacing, layout, footer links, a stylesheet of your own origin, words and languages by `ui_locales`), or your own | `logo_uri`, `logo_dark_uri`, `policy_uri`, `tos_uri`                                    |
| A limit on tries that servers share                                              | `tries/Tries`, for your `Authenticator`                                                                                                                                                 |                                                                                         |

## For apps

| Feature                                      | Layer                                                                          | A client's metadata                                                                              |
| -------------------------------------------- | ------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------ |
| Tokens for the app itself                    | `client-credentials/ClientCredentialsGrant`                                    | `client_credentials` in `grant_types`, and scopes of its own                                     |
| A signed assertion instead of a secret       | `client-assertion/ClientAssertion`                                             | `private_key_jwt`, `jwks` or `jwks_uri`                                                          |
| A token of the app's own platform            | `federated-credentials/FederatedCredentials`                                   | `federated_identities`                                                                           |
| Apps that register themselves                | `client-registration/RegistrationEndpoint`                                     |                                                                                                  |
| Shorter tokens                               | in core                                                                        | `access_token_lifetime`, `refresh_token_lifetime`, in seconds                                    |
| Is this token good?                          | `introspection/IntrospectionEndpoint`                                          |                                                                                                  |
| A token for one API                          | `resource-indicators/ResourceIndicators` with `Resources`                      | the API's scopes in `scopes`                                                                     |
| Access tokens an API can read itself         | `jwt-access-token/JwtAccessToken`                                              | `access_token_format` of `jwt`                                                                   |
| Tokens bound to the app's key                | `key-bound-tokens/KeyBoundTokens`, and `nonces: true` to ask for a fresh nonce | `dpop_bound_access_tokens` to accept nothing else                                                |
| A client certificate, and tokens bound to it | `client-certificates/ClientCertificates`, with the header your proxy sets      | `tls_client_auth` or `self_signed_tls_client_auth`, `tls_client_certificate_bound_access_tokens` |
| An API's own token, for whoever called it    | `token-exchange/TokenExchangeGrant`                                            | the grant in `grant_types`, `token_exchange_from` with the clients whose tokens it may exchange  |
| Asking for one exact thing, every time       | `rich-requests/RichRequests`, with its types                                   | `authorization_details_types`                                                                    |
| Give a token up                              | `revocation/RevocationEndpoint`                                                |                                                                                                  |
| Keys and documents fetched for a client      | `client-documents`, through `outgoing`                                         |                                                                                                  |

## Signing out

| Feature                            | Layer                                          | A client's metadata         |
| ---------------------------------- | ---------------------------------------------- | --------------------------- |
| An app asks to sign the person out | `logout/EndSessionEndpoint` on `logout/Logout` | `post_logout_redirect_uris` |
| Apps are told, server to server    | `back-channel-logout/BackChannelLogout`        | `backchannel_logout_uri`    |
| Apps are told, in the browser      | `front-channel-logout/FrontChannelLogout`      | `frontchannel_logout_uri`   |
| You end everything of an account   | `logout/Logout`, `endAccount` and `endApp`     |                             |
| Apps can watch the session         | `session-management/SessionManagement`         |                             |

## Serving and storing

| What                                           | Folder          |
| ---------------------------------------------- | --------------- |
| Routes for whatever is installed               | `http`          |
| The core endpoints as an `HttpApi`             | `http-api`      |
| RPC groups for administration                  | `rpc`           |
| State on any `effect/sql` client, backup       | `sql`           |
| Signing keys that rotate                       | `rotating-keys` |
| Calling addresses that apps name               | `outgoing`      |
| What `device` and `approval` ask while waiting | `polling`       |

## What is always there

| What                                                 | Folder          |
| ---------------------------------------------------- | --------------- |
| The issuer, its lifetimes and scopes                 | `configuration` |
| What an endpoint is, its errors and parameters       | `endpoint`      |
| Asking for authorization, and answering              | `authorization` |
| Access tokens and ID tokens                          | `token`         |
| What was granted, and what may still be done with it | `grant`         |
| Apps, and how they prove themselves                  | `client`        |
| Who is signed in                                     | `session`       |
| Asking a person to sign in or to agree               | `interaction`   |
| People, their claims and `/userinfo`                 | `account`       |
| Signing keys                                         | `keys`          |
| The discovery document                               | `discovery`     |
| Records, tables, secrets and an outbox               | `storage`       |
| Identifiers and addresses                            | `identifier`    |
| Lifecycle rules as data                              | `rule`          |
| What a feature is, and the slots it fills            | `feature`       |

## Beside the provider

Packages that know nothing of OpenID Connect.

| What                                     | Package       |
| ---------------------------------------- | ------------- |
| Mail                                     | `smtp`        |
| A directory                              | `ldap`        |
| Sending people and groups to an app      | `scim`        |
| Where an address is, from an MMDB file   | `ip-location` |
| Reading and writing BER                  | `ber`         |
| Passkeys, the ceremonies                 | `webauthn`    |
| Passkeys, kept in the provider's records | `passkeys`    |
| Reading certificates                     | `x509`        |
| One-time codes                           | `totp`        |

For FAPI 2.0, put `security-profile/SecurityProfile` over the client registry and set a client's `security_profile` to `fapi2`, or
`fapi2-message-signing`. Such a client must push its requests, use PKCE, bind its tokens and prove itself with a key or a
certificate; one that has only a secret, or none, is not known at all. Give `SecurityProfile.algorithms` to the DPoP, client
assertion and request object layers, `audience: "IssuerOnly"` to client assertions, and `longest: SecurityProfile.longestRequest` to
request objects. A client that demands something whose layer is missing is refused.

Whatever calls an address an app names (key documents, sector identifiers, request objects, back-channel logout, CIBA,
and SCIM through `Outgoing.layerClient`) takes `outgoing/Outgoing`. It looks the name up, refuses the call if any address found is not public, connects to
the address it checked, and follows no redirect. Plain HTTP and private networks need `allowed`, a list of networks.
`Connector.layerBun` makes the connection with Bun's `fetch`, over TLS for the name that was asked for. On another
runtime provide a `Connector` of your own; with `layerBun` there, calls over TLS fail.

Client certificates are read by what you give `client-certificates/Certificates`; `x509` reads them. The proxy in front must set its own header on every request, replacing whatever the caller sent,
and `certificateHeader` in the HTTP options must name it. With `trust: "VerifiedByProxy"` the proxy checks certificates
against your authority and an app is known by a name in its certificate. With `"AnyCertificate"` the proxy only passes
them on and an app is known by the certificate itself. One provider offers one of the two. `apps/interop/proxies` has
Caddy and Traefik set up for both, and tests that a forged header is not believed. Nothing but the proxy may reach the
provider's own port: there a forged header works. Traefik picks its client certificate options by the TLS host name, so
each mode needs its own.

## Adding your own

A feature is a value: entries, each with a name, for slots. `Features.layer` adds one while the program is built.

```ts
class OnlyStaff extends Context.Service<OnlyStaff, Feature>()("OnlyStaff") {
  static readonly layer = Features.layer(
    OnlyStaff,
    Effect.map(Staff, (staff) => [
      AuthorizationChecks.entry("only_staff", ({ session }) => staff.check(session.signIn.account)),
    ]),
  )
}
```

A name that is in a slot already, or an entry that comes after its slot was read, fails the layer. A feature that relies
on another asks for it (`yield* Logout`), and then its type says so.

| Slot                                              | Where                               | To add                                                                          |
| ------------------------------------------------- | ----------------------------------- | ------------------------------------------------------------------------------- |
| `ExtensionKinds`                                  | `authorization/RequestExtensions`   | a parameter of a request that stays with the grant, and what to tell the person |
| `TokenChecks`                                     | `token/TokenEndpoint`               | what every token request of a client must come with                             |
| `TokenRules`                                      | `token/TokenRules`                  | what a token request changes about its token                                    |
| `ConfirmationKinds`                               | `token/Confirmations`               | how a token bound to something is presented                                     |
| `RequestProofs`                                   | `authorization/RequestProofs`       | a proof that comes with a pushed request                                        |
| `AccessTokenFormats`                              | `token/AccessTokenFormats`          | another form of access token                                                    |
| `ScopeSources`                                    | `account/Scopes`                    | where more scopes come from                                                     |
| `Endpoints`, `Metadata`                           | `endpoint/Endpoint`                 | an endpoint, and its part of the discovery document                             |
| `GrantTypes`                                      | `token/TokenEndpoint`               | a grant at the token endpoint                                                   |
| `ResponseTypes`, `ResponseModes`                  | `authorization`                     | what an authorization answers with, and how it travels                          |
| `RequestResolution`                               | `authorization/RequestResolution`   | another way for a request to arrive                                             |
| `AuthorizationChecks`                             | `authorization/Authorization`       | who may use a client; a person who may not is refused                           |
| `AuthorizationDemands`                            | `authorization/Authorization`       | what a session must be for a client; one that falls short signs in again        |
| `AuthorizationFields`, `AuthorizationCompletions` | `authorization/Authorization`       | something more in the answer, and what to do before there is one                |
| `Continuations`                                   | `authorization/Continuations`       | something else to do once a person agrees, such as releasing a device           |
| `AuthenticationMethods`                           | `client/ClientAuthentication`       | a way for a client to prove itself, advertised and open to registration         |
| `UnlistedMethods`                                 | `client/ClientAuthentication`       | one that is neither                                                             |
| `SecretChecks`                                    | `client/ClientAuthentication`       | another kind of stored secret                                                   |
| `LogoutSteps`                                     | `logout/Logout`                     | something to do when a session ends                                             |
| `SignInHolders`                                   | `interaction/SignInHolders`         | where a sign-in that came too late is kept                                      |
| `RegistrationChecks`                              | `client-registration/Registrations` | what a client that registers itself must satisfy                                |

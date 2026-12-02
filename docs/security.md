# Security

## What the provider does

| Against                                        | What it does, by default                                                                                                                                                                                                                                                                                                                                           | Where it is tested or proved                                                                                |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------- |
| a stolen code                                  | always: PKCE with S256 is required; a code works once, for 60 seconds, and using it twice ends the grant                                                                                                                                                                                                                                                           | `tokens.test.ts`; `stores.test.ts` and `specs/races`, replayed against each store; `grant/Lifecycle`, by Z3 |
| a stolen refresh token                         | always: it is replaced on every use, and using an old one ends the grant                                                                                                                                                                                                                                                                                           | `tokens.test.ts`; `specs/races`, replayed; `grant/Lifecycle`, by Z3                                         |
| a stolen access token                          | always short lives and revocation; bound to a key (DPoP) or a certificate where you turn that on                                                                                                                                                                                                                                                                   | `lifetimes.test.ts`, `RevocationEndpoint.test.ts`, `dpop.test.ts`, `mtls.test.ts`                           |
| a copy of the database                         | always: codes, tokens, sessions and links are kept as hashes, and signing keys are wrapped                                                                                                                                                                                                                                                                         | `storage/Table.test.ts`, `RotatingKeys.test.ts`                                                             |
| an open redirector                             | always: a redirect URI must match exactly, and nothing is redirected until it and the client are known good                                                                                                                                                                                                                                                        | `identifier/Uris.test.ts`, `AuthorizationRequest.test.ts`, `failures.test.ts`                               |
| mixing up providers                            | always: `iss` is in every authorization response                                                                                                                                                                                                                                                                                                                   | `authorization.test.ts`                                                                                     |
| finishing another person's sign-in             | always: an interaction works once, in the browser that started it                                                                                                                                                                                                                                                                                                  | `interactions.test.ts`, `tabs.test.ts`                                                                      |
| session fixation                               | always: signing in makes a new session                                                                                                                                                                                                                                                                                                                             | `authorization.test.ts`                                                                                     |
| clickjacking, injected scripts                 | always: pages may not be framed and run only their own scripts; `pages` escapes what it shows                                                                                                                                                                                                                                                                      | `http/Replies.test.ts`, `pages.test.ts`, `interactions.test.ts`                                             |
| a page's form sent elsewhere                   | always: a form may go to this provider, and where it ends at an app, over https or the app's own scheme                                                                                                                                                                                                                                                            | `http/Replies.test.ts`, `pages.test.ts`                                                                     |
| forged `Host` and forwarded headers            | always: every address is made from the issuer; forwarded addresses count only from as many proxies as you trust (none by default)                                                                                                                                                                                                                                  | `pages.test.ts`, `http/ClientAddress.test.ts`                                                               |
| guessing passwords and codes                   | always: tries are limited per account and per network, counted in records shared by every instance                                                                                                                                                                                                                                                                 | `tries/Tries.test.ts`, `apps/product/test/passwords.test.ts`                                                |
| settings that are not safe                     | the images do not start on an issuer without https (but on localhost), a redirect URI with a wildcard, or a wrapping key that is not random                                                                                                                                                                                                                        | `apps/server/test/server.test.ts`, `apps/product/test/domain.test.ts`, `WrappingKey.test.ts`                |
| the store down at the start                    | the images answer 503 and try again every five seconds; a setting that is wrong stops them                                                                                                                                                                                                                                                                         | `http/Rising.test.ts`, `apps/product/boot.sh` (in CI)                                                       |
| an email that is not proven                    | the product sends a sign-in link only to a verified address; an invite verifies the address it went to when opened, if it is still the account's; two accounts cannot share an email                                                                                                                                                                               | `apps/product/test/mail.test.ts`, `domain.test.ts`                                                          |
| what an app calls a person                     | always: `sub` is the account's id, or a hash of it with the app's sector; the sector an app was first given is recorded and kept, so a `sub` it has had never changes; an app that registers itself may add addresses only under a `sector_identifier_uri` on that sector, and cannot change its subject type; nothing falls back to another id, the request fails | `PairwiseSubjects.test.ts` (against the old formula too), `failures.test.ts`                                |
| an outage told apart from a forgery            | always: a store that is down is `server_error` (503), never a wrong credential; a forged or broken token is never a 5xx                                                                                                                                                                                                                                            | `forged.test.ts`, `failures.test.ts`, `ClientAssertion.test.ts`                                             |
| learning who has an account                    | the product: a wrong password, and asking for a sign-in link, take about as long whether or not the account exists; open sign-up says when a username is taken                                                                                                                                                                                                     | `apps/product/test/timing.test.ts`, `mail.test.ts` (measured)                                               |
| secrets in logs, traces and metrics            | the images write no query and no secret part of a path; traces go through a list of allowed attributes                                                                                                                                                                                                                                                             | `apps/product/test/quiet.test.ts`, `apps/product/e2e/telemetry.test.ts` (to a collector)                    |
| an app's address that leads into your network  | always: server-to-server calls reach public addresses only, connect to the address checked, and are not redirected                                                                                                                                                                                                                                                 | `outgoing/Outgoing.test.ts`                                                                                 |
| an ID token used as an access token, or a hint | always: each kind of JWT has its own `typ`, and it is checked                                                                                                                                                                                                                                                                                                      | `token/IdTokens.test.ts`, `JwtAccessToken.test.ts`                                                          |

The rules for codes, tokens and sessions are data that the server runs and Z3 proves for every input. Racing requests are
modelled in Lean and replayed against each store, as are endings that overlap with sign-ins.

## Ending access

| When                                                                                           | What happens by default                                                                                                                                                                                                                                                                                               | Where it is tested or proved                                                      |
| ---------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| the product: someone is disabled or removed, signs out everywhere or is signed out by an admin | every session and grant ends, offline ones too, and their apps are told                                                                                                                                                                                                                                               | `apps/product/test/endingAccess.test.ts`                                          |
| the product: a password or code app is set or removed, or a passkey removed                    | the same, but the browser that made the change stays signed in                                                                                                                                                                                                                                                        | `endingAccess.test.ts`, `specs/endings`                                           |
| the product: someone loses access to an app, by a group, a directory or the app's own settings | that app's grants end, it is told, and it gets no more tokens for them                                                                                                                                                                                                                                                | `endingAccess.test.ts`                                                            |
| a person ends one of their sessions, or an app signs them out                                  | its grants end, but for those with `offline_access`, and its apps are told                                                                                                                                                                                                                                            | `Logout.test.ts`                                                                  |
| a sign-in, code, refresh or grant overlaps with any of these                                   | what began before the ending is refused wherever it is used                                                                                                                                                                                                                                                           | `specs/endings`, replayed against each store; `stand` in `grant/Lifecycle`, by Z3 |
| nothing ends it                                                                                | a session ends 14 days after its sign-in, however much it is used; ID tokens, access tokens and codes end with it, but for grants with `offline_access`, which end 14 days after they were given                                                                                                                      | `lifetimes.test.ts`; `stand`, by Z3                                               |
| the product: a sign-in finishes after its request ran out                                      | it is held for that browser for two minutes, and finishes the app's next request once; never one with `prompt=none`, one about someone else, or a new sign-in but its own; while it waits, nothing is answered silently for another account; another account's sign-in, a newer one, a sign-out or an ending drops it | `held-sign-in.test.ts`; `held-sign-in/HeldPolicy`, by Z3; `specs/held`            |
| tabs, the back button, a restored tab, no cookies                                              | each request gets its own answer, once; a page that is over says so and leads on                                                                                                                                                                                                                                      | `tabs.test.ts`                                                                    |
| an app that must be told is slow or down                                                       | nothing waits for it; it is told again for about an hour, from records                                                                                                                                                                                                                                                | `BackChannelLogout.test.ts`                                                       |
| the product in a browser, with Apache's `mod_auth_openidc` as the app                          | a sign-in that overlaps with a new password does not survive it; the app ends its own session                                                                                                                                                                                                                         | `apps/product/e2e/endingAccess.test.ts`                                           |
| the product in a browser, with three apps                                                      | one sign-in opens all three without asking; signing out of one tells all three, by back-channel and in the browser by front-channel; disabling the person tells all three                                                                                                                                             | `apps/product/e2e/threeApps.test.ts`                                              |

Not every app can be told. An app is told only through an address it gave: a back-channel address its server answers
(the provider must be able to reach it), or a front-channel page the browser opens while the person signs out. An app
with neither, which is often a single-page app or a mobile app, keeps its own session until its tokens run out or it
asks again; a mobile app is never told by front-channel, as no browser of its opens the page. Every app is refused new
tokens at once.

With the library, call `Logout.endAccount`, `Logout.end` or `Logout.endApp`. Ending a `Session` with `Sessions.end` only
removes that session. An `Authenticator` of your own that can overlap with a change of credentials should read
`Endings.of` before it checks them, and pass the number on as `asOf`.

Losing access to an app is checked when it happens and whenever the app asks for a token. An access token given in an
overlap is refused while they have no access, and works until it runs out if access is given back by then.

A grant is refused when its account is disabled or gone, wherever it is used: codes, refresh, introspection and UserInfo
ask one rule, `stand`. Sessions and grants stored before endings were counted go on working, and the first ending ends
them.

A JWT access token cannot be taken back. After any of these, an API that only checks its signature goes on accepting it
until it runs out: an hour at most, or less where an app's own setting says so. It gets nothing from this provider in
that time: UserInfo and token exchange refuse it, and introspection says at once that it is not active, so an API that
must know should ask. An ID token says who signed in and when, and cannot be taken back either.

## What you must do

- **Serve it over HTTPS**, behind a proxy that does not cache and passes the host on. Cookies are `__Host-` cookies and
  are not sent otherwise.
- **Keep its own port private.** With `OIDC_TRUSTED_PROXIES` or `certificateHeader`, whoever reaches the port can claim any
  address or certificate. The proxy must replace those headers on every request.
- **Keep addresses out of the proxy's log.** An address can hold a one-time link, the id of a sign-in page, a code, a
  state, a hint or a `request_uri`. The images write the path alone to their log, without what is secret in it, and
  nothing that comes after it; a proxy in front writes the whole address unless told not to. Have it leave out the query,
  and what follows `/link/`, `/sign-up/`, `/interaction/` and `/logout/`. The same goes for traces it makes.
- **Say how many proxies are in front.** `OIDC_TRUSTED_PROXIES` or `trusted_proxies`. Without it, behind a proxy, nobody's
  address is known, and tries are limited for each account alone, so one person can lock another out. The images warn of it
  in the log, at the start and when a forwarded request first arrives, and on `/healthz` from then on.
- **Limit tries.** The images keep count in the records, so that servers share it: 10 in five minutes from one address (an
  IPv6 /64) for one account, 60 from one address, 200 for one account. So one address cannot lock someone out. A count
  starts again every five minutes by the clock, so twice as many fit around that moment. If you write your own
  `Authenticator`, use `tries/Tries` or limit it yourself.
- **Keep the wrapping key** apart from the database, and back it up.
- **Keep clocks right.** Proofs and assertions are refused when they are a minute or so off.
- **Protect what you add.** The RPC groups carry no authentication; put your own in front.

## Choices that weaken it

Each is off unless you choose it, for one client or one layer.

| Choice                                       | What it costs                                                          |
| -------------------------------------------- | ---------------------------------------------------------------------- |
| `pkce: "Optional"` for a confidential client | a code can be used by whoever steals it along with the client's secret |
| `refresh_token_rotation: false`              | a stolen refresh token works until it is revoked                       |
| `Implicit.layer`                             | tokens travel in a URL                                                 |
| registration open to anyone                  | anyone can add an app that asks your people for consent                |
| `consent: "Implicit"`                        | nobody is asked before an app is given their details                   |
| allowing networks in `Outgoing`              | an app's address may reach them; with registration open, anyone's may  |
| JWT access tokens                            | they work until they run out, whatever is revoked                      |
| `OIDC_SIGN_OUT_DISABLED=false`               | someone who is disabled keeps their sessions for when they are enabled |
| `OIDC_SIGN_OUT_NEW_CREDENTIALS=false`        | whoever had the old password or passkey stays signed in                |
| `OIDC_SIGN_OUT_LOST_ACCESS=false`            | an app goes on with its refresh token after someone left its group     |

## A front end of your own

`steps/StepRoutes` (in the product, `OIDC_FRONT_END`) lets a front end you write ask a person each step of a sign-in
over `/api/v1/interactions/{id}`, described at `/api/v1/openapi.json`. The provider sends the browser to the front end
with the interaction after the hash, `#interaction=...`, so it never reaches the front end's server or its logs.

The browser is bound the same way wherever the front end is: by the interaction's id together with the provider's own
`__Host-` browser cookie, set when the app's request came in. Another browser gets `Gone`.

| Where the front end is                                         | What it needs                                                                                                                                    |
| -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| the issuer's host, behind one proxy (`id.example/ui`)          | nothing more; this is the simplest                                                                                                               |
| a host beside it (`login.example.com` beside `id.example.com`) | `fetch` with `credentials: "include"`; CORS is open, with credentials, to that one origin. Passkeys made for the issuer's host do not work there |
| another site                                                   | refused: browsers do not send the provider's cookies to another site, so the browser could not be bound without giving the front end a secret    |

An answer is refused before its body is read unless its `Origin` is the issuer's or the front end's, and it is JSON, so a
form posted from another site cannot answer. Every reply is `no-store`. When a step is decided the API answers `Continue`
with the provider's own address; the browser goes there, the provider sets the session and sends the browser on to the
app. A front end never sees a code, a token or a session secret.

The front end's own page must keep it that way:

- `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' https:; connect-src <issuer>; form-action 'none'; frame-ancestors 'none'; base-uri 'none'`: no scripts but its own, calls only to the provider, and it may not be framed.
- `Referrer-Policy: no-referrer` and `X-Content-Type-Options: nosniff`.
- Read the interaction from `location.hash`, then remove it with `history.replaceState`; never send it to your own server or analytics.

`apps/product/front-ends` has such a front end twice, in plain HTML and in React, served this way by
`apps/product/e2e/frontEnd.test.ts`, which signs people in through each in a browser by password and by passkey, keeps an
account, and replays an old step.

The provider still serves these itself, because only it can: the authorization endpoint and `Continue` (the app's code
and `form_post` come from it), sign-out and its frames (front-channel needs its origin, back-channel its key), one-time
links (they set the session), the device and approval pages apps print links to, and the page for a sign-in that has run
out. The API's own replies are JSON and are not framed.

## What is written down

The images' logs say the method, the path and the status of each request. A path's secrets (one-time links, and the ids of
sign-in, sign-out and approval pages) are `REDACTED`, and so is the whole path of an address that does not exist. Traces,
where `OTEL_EXPORTER_OTLP_ENDPOINT` turns them on, go through `http/QuietTracer`: a list of the attributes that may be
written, with no query and no full address among them, and no more of an error than its name. With the library, add
`QuietTracer.layer` over your tracer and `NotFound.layer` to your routes. `apps/product/test/quiet.test.ts` sends secrets in
addresses and looks for them in what was written. `apps/product/e2e/telemetry.test.ts` points the product at a collector
of its own, signs a person in with a wrong and then a right password, takes the tokens and asks for userinfo, and finds
none of the passwords, the code, the tokens, the admin token, the setup link, the cookies or the email in the traces,
logs and metrics it was sent.

## Known limits

- No page or layer tells a person about sign-ins in other browsers; the product does, if mail is on.
- Revoking a grant does not end a JWT access token early.
- CIBA's push mode cannot be used with bound tokens.
- For CIBA's ping and push, the request's id and the app's notification token are stored as they are, until they run out
  or are sent. The id is no use without the app's own credentials.
- Only Bun's connector for outgoing calls is included.
- Open sign-up says when a username is taken, as it must for a person to choose another. It is limited to a few tries
  from one network. A wrong password, and asking for a sign-in link, answer alike whether or not the account exists
  (`apps/product/test/timing.test.ts` and `mail.test.ts` measure it).

The conformance results, and how each was got, are on [the conformance page](../conformance-results/README.md).

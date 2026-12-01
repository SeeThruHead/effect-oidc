# Security

## What the provider does

| Against                                        | What it does                                                                                               |
| ---------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| a stolen code                                  | PKCE with S256 is required; a code works once, for 60 seconds, and using it twice ends the grant           |
| a stolen refresh token                         | it is replaced on every use, and using an old one ends the grant                                           |
| a stolen access token                          | short lives, revocation, and tokens bound to a key or certificate where you turn that on                   |
| a copy of the database                         | codes, tokens and sessions are hashes, and signing keys are wrapped                                        |
| an open redirector                             | a redirect URI must match exactly, and nothing is redirected until it and the client are known good        |
| mixing up providers                            | `iss` is in every authorization response                                                                   |
| finishing another person's sign-in             | an interaction works once, in the browser that started it                                                  |
| session fixation                               | signing in always makes a new session                                                                      |
| clickjacking, injected scripts                 | pages may not be framed and run only their own scripts; `pages` escapes what it shows                      |
| an app's address that leads into your network  | server-to-server calls reach public addresses only, connect to the address checked, and are not redirected |
| an ID token used as an access token, or a hint | each kind of JWT has its own `typ`, and it is checked                                                      |

The rules for codes, tokens and sessions are data that the server runs and Z3 proves for every input. Racing requests are
modelled in Lean and replayed against each store.

## What you must do

- **Serve it over HTTPS**, behind a proxy that does not cache and passes the host on. Cookies are `__Host-` cookies and
  are not sent otherwise.
- **Keep its own port private.** With `OIDC_TRUST_PROXY` or `certificateHeader`, whoever reaches the port can claim any
  address or certificate. The proxy must replace those headers on every request.
- **Limit tries.** The images limit password and sign-up attempts in memory, for each server. If you write your own
  `Authenticator`, limit it yourself.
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

## Known limits

- No page or layer tells a person about sign-ins in other browsers; the product does, if mail is on.
- Revoking a grant does not end a JWT access token early.
- CIBA's push mode cannot be used with bound tokens.
- For CIBA's ping and push, the request's id and the app's notification token are stored as they are, until they run out
  or are sent. The id is no use without the app's own credentials.
- Only Bun's connector for outgoing calls is included.

The conformance results, and how each was got, are on [the conformance page](../conformance-results/README.md).

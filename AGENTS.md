# effect-oidc

An OpenID Connect provider for Effect. Read `docs/design.md` first.

| Path                                                                                                                               | What                                                                                                    |
| ---------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| `packages/core`                                                                                                                    | protocol rules, transport and storage free                                                              |
| `packages/grant-*`                                                                                                                 | one grant type each                                                                                     |
| `packages/introspection`, `packages/revocation`                                                                                    | RFC 7662 and RFC 7009                                                                                   |
| `packages/logout*`, `packages/session-management`                                                                                  | single logout, each channel opt-in                                                                      |
| `packages/registration`, `client-documents`, `client-assertion`, `federated-credentials`, `request-object`, `pairwise`, `implicit` | dynamic clients and what they may ask for, each opt-in                                                  |
| `packages/webauthn`, `packages/totp`                                                                                               | passkeys and one-time codes                                                                             |
| `packages/par`                                                                                                                     | pushed authorization requests, RFC 9126                                                                 |
| `packages/resource-indicators`, `jwt-access-token`, `rar`                                                                          | tokens for one API, RFC 8707 and 9068, and rich requests, RFC 9396                                      |
| `packages/dpop`                                                                                                                    | tokens bound to the app's key, RFC 9449                                                                 |
| `packages/mtls`, `ber`                                                                                                             | client certificates, RFC 8705, and the encoding they and LDAP use                                       |
| `packages/fapi`                                                                                                                    | the FAPI 2.0 profile, over a client registry                                                            |
| `packages/outgoing`                                                                                                                | calls to addresses an app names: public ones only, no redirects                                         |
| `packages/ciba`                                                                                                                    | asking a person on their own device                                                                     |
| `packages/jarm`                                                                                                                    | signed authorization responses                                                                          |
| `packages/ip-location`                                                                                                             | where an address is, read from an MMDB file                                                             |
| `packages/ldap`                                                                                                                    | an LDAP search client on Effect's sockets                                                               |
| `packages/scim`                                                                                                                    | sending people and groups to an app over SCIM                                                           |
| `packages/smtp`                                                                                                                    | a mail client on Effect's sockets                                                                       |
| `packages/keys-rotating`                                                                                                           | signing keys that rotate, wrapped at rest                                                               |
| `packages/store-sql`                                                                                                               | the record store on any `effect/sql` client                                                             |
| `packages/rpc`                                                                                                                     | RPC groups for endpoints, sessions, clients and keys                                                    |
| `packages/http-api`                                                                                                                | the core endpoints as an `HttpApi`                                                                      |
| `packages/http`                                                                                                                    | `HttpRouter` routes for whatever endpoints are installed                                                |
| `packages/ui-default`                                                                                                              | sign-in and consent pages                                                                               |
| `packages/tests`                                                                                                                   | the tests of every shipped package, at 100%                                                             |
| `packages/proofs`                                                                                                                  | the Z3 proofs of the lifecycle rules                                                                    |
| `apps/server`                                                                                                                      | the plain Docker image: a YAML file, SQL storage, the default pages                                     |
| `apps/product`                                                                                                                     | the Pocket ID replacement: users, groups, passkeys, audit; uses the packages through their exports only |
| `apps/docs`                                                                                                                        | builds the documentation site from `docs` and the examples                                              |
| `apps/examples`                                                                                                                    | one provider served five ways, run by its tests                                                         |
| `apps/interop`                                                                                                                     | `openid-client`, and client certificates behind Caddy and Traefik                                       |
| `apps/conformance`                                                                                                                 | the deployment under test and the OpenID Foundation suite runner                                        |
| `packages/lint`                                                                                                                    | house lint rules and the attribution guard                                                              |

## Commands

Everything runs through package scripts wrapped by moon. Never call a tool binary directly, and run one heavy command
at a time.

- `bun install`, then `bun run check` for everything.
- `cd apps/conformance && bun run suite:up && bun run suite basic && bun run suite:down` runs a certification plan.
- `bun run suite:review <plan>` there drives a headless browser through the modules the suite wants a person to look at.
- `bun run moon run core:check` for one project.

## Rules

- Shipped packages depend on `effect` and `@effect/*` only.
- `packages/core/src` imports nothing from `effect/http`, `effect/http-api`, `effect/rpc` or `effect/sql` (lint).
- No comments, loops, mutation, casts, `interface`, nested `if` (lint).
- A lifecycle rule is a clause in `core/Rule` form, never an `if` in a handler, so the proofs cover it.
- `specs/races` is the Lean model of racing requests; change it, run `check.sh`, commit the exports.
- Coverage is 100% and every test asserts behaviour.

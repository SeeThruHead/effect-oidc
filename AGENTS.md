# effect-oidc

An OpenID Connect provider for Effect. Read `docs/design.md` first.

| Path                   | What                                                                                                    |
| ---------------------- | ------------------------------------------------------------------------------------------------------- |
| `packages/provider`    | the provider, one folder per subject; depends on `effect` alone                                         |
| `packages/ber`         | the encoding that LDAP and certificates use                                                             |
| `packages/ip-location` | where an address is, read from an MMDB file                                                             |
| `packages/ldap`        | an LDAP search client on Effect's sockets                                                               |
| `packages/scim`        | sending people and groups to an app over SCIM                                                           |
| `packages/smtp`        | a mail client on Effect's sockets                                                                       |
| `packages/totp`        | one-time codes                                                                                          |
| `packages/webauthn`    | passkey ceremonies                                                                                      |
| `packages/passkeys`    | passkeys kept in the provider's records                                                                 |
| `packages/x509`        | reading certificates                                                                                    |
| `packages/end-to-end`  | the tests that need a whole provider, and their setup                                                   |
| `packages/proofs`      | the Z3 proofs of the lifecycle rules                                                                    |
| `apps/server`          | the plain Docker image: a YAML file, SQL storage, the default pages                                     |
| `apps/product`         | the Pocket ID replacement: users, groups, passkeys, audit; uses the packages through their exports only |
| `apps/docs`            | builds the documentation site from `docs` and the examples                                              |
| `apps/examples`        | one provider served five ways, run by its tests                                                         |
| `apps/interop`         | `openid-client`, and client certificates behind Caddy and Traefik                                       |
| `apps/conformance`     | the deployment under test and the OpenID Foundation suite runner                                        |
| `packages/lint`        | house lint rules and the attribution guard                                                              |

## Commands

Everything runs through package scripts wrapped by moon. Never call a tool binary directly, and run one heavy command
at a time.

- `bun install`, then `bun run check` for everything.
- `cd apps/conformance && bun run suite:up && bun run suite basic && bun run suite:down` runs a certification plan.
- `bun run suite:review <plan>` there drives a headless browser through the modules the suite wants a person to look at.
- `bun run moon run provider:check` for one project.

## Rules

- Shipped packages depend on `effect` and `@effect/*` only.
- A core folder of the provider (the list is in `packages/lint/oxlintrc.json`) imports no feature, and nothing from `effect/http`, `effect/http-api`, `effect/rpc` or `effect/sql` (lint).
- No comments, loops, mutation, casts, `interface`, nested `if` (lint).
- A lifecycle rule is a clause in `rule/Rule` form, never an `if` in a handler, so the proofs cover it.
- `specs/races`, `specs/endings` and `specs/held` are the Lean models of what overlaps; change one, run `specs/check.sh`, commit the exports.
- Coverage is 100% and every test asserts behaviour.

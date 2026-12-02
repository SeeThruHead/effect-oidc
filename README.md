# effect-oidc

[![check](https://github.com/SeeThruHead/effect-oidc/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/SeeThruHead/effect-oidc/actions/workflows/check.yml)
[![conformance](https://github.com/SeeThruHead/effect-oidc/actions/workflows/conformance.yml/badge.svg?branch=main)](https://github.com/SeeThruHead/effect-oidc/actions/workflows/conformance.yml)

The sign-in authority for an organisation: it signs people in once for all of its apps, keeps one session for each
browser across them, and when someone signs out of one, or is disabled, every app is told. The pages are yours to theme,
or bring a front end of your own over its sign-in API.

It is an OpenID Connect provider (the server that apps send people to, to sign in) made of
[Effect](https://effect.website) layers. Take the parts you need, or run one of the two images.
`apps/product/e2e/threeApps.test.ts` shows it in a browser with three apps: one sign-in opens all three, and signing out
of one, or being disabled, ends all three.

- `packages/provider` is the provider, and depends on `effect` alone. Its core is protocol rules with no HTTP, no storage
  and no UI in it; `HttpRouter`, `HttpApi`, RPC, SQL and the pages are folders over it that cost nothing until imported.
- Runtime dependencies are `effect` and `@effect/*`, and nothing else.
- Mail, LDAP, SCIM, passkeys and the like are packages of their own, with nothing of OpenID Connect in them.
- Every extension (refresh tokens, revocation, logout, registration, request objects and more) is a layer. Leave the
  layer out and the feature is absent.
- `apps/server` is a plain image set up by a YAML file. `apps/product` is one with people, groups, passkeys and admin
  pages.

## Status

- Not released. Nothing is on npm, no image is published, and names may still change.
- **Not certified.** Certification is a submission to the OpenID Foundation, which has not been made. Its conformance
  suite is run against `apps/conformance`, a deployment made for it; see [below](#conformance).
- The rules about codes and tokens are data the server evaluates, and Z3 proves that same data for every input. Every
  interleaving in the Lean models, of racing requests and of endings that overlap with sign-ins, is replayed against
  memory, SQLite, PGlite and, in CI, a PostgreSQL server. The rest is tested, not proved.
- Nobody outside the project has audited it.

## Try it

With Docker, bash and curl:

```sh
apps/product/try.sh
```

It builds the product's image, starts it on `localhost:8080` and prints the link that sets up the first admin. Ctrl-C
stops it and forgets everything.

As a library, `apps/examples` has one provider served five ways. `bun install`, then
`cd apps/examples && bun run router`.

## Read

- [The guide](docs/guide.md) to use it, and [the features](docs/features.md) to choose from
- [The product](docs/product.md) to run the sign-in server with its admin pages
- [Security](docs/security.md): what it defends against and what it leaves to you
- [The design](docs/design.md) to change it

## Run the tests

With [Bun](https://bun.sh) 1.4.4:

```sh
bun install
bun run check
```

That is types, lint, format, unit and end-to-end tests, coverage, the Z3 proofs and the replayed races. The rest need
more:

| What                                             | Needs            | Command                                     |
| ------------------------------------------------ | ---------------- | ------------------------------------------- |
| the product in a browser, and an app it tells    | Chromium, Docker | `cd apps/product && bun run test:e2e`       |
| the stores and models on a PostgreSQL server     | PostgreSQL       | `POSTGRES_URL=postgres://... bun run check` |
| client certificates behind Caddy and Traefik     | Docker           | `cd apps/interop && bun run proxies`        |
| the conformance suite, every plan or those named | Docker           | `cd apps/conformance && bun run suite:all`  |
| the Lean models                                  | Lean             | `sh specs/check.sh`                         |
| mutation testing of one folder or package        |                  | `SUBJECT=grant bun run mutate`              |

Chromium is looked for at `/usr/bin/chromium`; `CHROMIUM` says another place. `bun run suite:down` stops the suite.

## Conformance

CI runs every plan here against the suite, on `main` when the provider or the deployment under test changes, and on a
pull request that changes the plans. [The results](conformance-results/README.md) say the commit and the run each came
from, what Warning, Review and Skipped mean, and every test that is not a plain pass.

| Plan                               | What                                        |
| ---------------------------------- | ------------------------------------------- |
| `basic`                            | Basic OP: the code flow                     |
| `basic-themed`                     | Basic OP again, with a theme on every page  |
| `implicit`                         | Implicit OP                                 |
| `hybrid`                           | Hybrid OP                                   |
| `config`                           | Config OP: discovery                        |
| `dynamic`                          | Dynamic OP: registration                    |
| `rp-initiated-logout`              | RP-Initiated Logout                         |
| `session-management`               | Session Management                          |
| `frontchannel-rp-initiated-logout` | Front-Channel Logout                        |
| `backchannel-rp-initiated-logout`  | Back-Channel Logout                         |
| `fapi2-security-profile`           | FAPI 2.0 Security Profile, with DPoP        |
| `fapi2-message-signing`            | FAPI 2.0 Message Signing                    |
| `fapi-ciba-poll`                   | FAPI-CIBA, polled, with client certificates |
| `fapi-ciba-ping`                   | FAPI-CIBA, pinged, with client certificates |

## Security problems and licence

Report security problems [in private](SECURITY.md). The code is under the [MIT licence](https://github.com/SeeThruHead/effect-oidc/blob/main/LICENSE).

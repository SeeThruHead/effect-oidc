# effect-oidc

An OpenID Connect provider (the server) made of Effect layers. Take the parts you need, or run the Docker image.

- `packages/provider` is the provider, and depends on `effect` alone. Its core is protocol rules with no HTTP, no storage
  and no UI in it; `HttpRouter`, `HttpApi`, RPC, SQL and the pages are folders over it that cost nothing until imported.
- Runtime dependencies are `effect` and `@effect/*`, and nothing else.
- Mail, LDAP, SCIM, passkeys and the like are packages of their own, with nothing of OpenID Connect in them.
- Every extension (refresh tokens, revocation, logout, registration, request objects and more) is a layer. Leave the
  layer out and the feature is absent.
- The rules about codes and tokens are data the server evaluates; the same data is proved with Z3 for every input, and
  every interleaving of racing requests in a Lean model is replayed against memory, SQLite and PostgreSQL.
- It is not certified. The OpenID Foundation's conformance suite is run against `apps/conformance`. Eleven plans passed in
  CI on `f66156a`, before this repository was on GitHub: Basic, Config, RP-Initiated, Back-Channel and Front-Channel
  Logout, Session Management, Dynamic, FAPI 2.0 Security Profile and Message Signing, and FAPI-CIBA polled and pinged.
  Implicit and Hybrid were only run by hand, before the provider's folders were rearranged. CI on GitHub-hosted runners,
  with every plan, is on its way. The [results](conformance-results/README.md) committed here are of earlier commits.

Read [the guide](docs/guide.md) to use it, [the features](docs/features.md) to choose from, [the product](docs/product.md) to run the sign-in server with its admin pages,
and [the design](docs/design.md) to change it. Nothing is published yet.

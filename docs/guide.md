# Guide

## A provider in one file

[`apps/examples/src/Provider.ts`](../apps/examples/src/Provider.ts) is a whole provider: one client, one account, keys
and records in memory. Four things are yours to replace, each a service with a layer:

| Service           | Question it answers                       | Layers here                                            |
| ----------------- | ----------------------------------------- | ------------------------------------------------------ |
| `ClientRegistry`  | which apps may sign people in             | `layerStatic`, `layerRecords`, `layerStaticAndRecords` |
| `AccountProvider` | who is this, and what is known about them | `layerStatic`                                          |
| `KeyStore`        | what signs tokens                         | `layerStatic`, `layerGenerated`, `RotatingKeys.layer`  |
| `Records`         | where state is kept                       | `layerMemory`, `SqlRecords.layer`                      |

`Provider.layer` builds the endpoints on top. Each grant is a layer beside it. [Storing](storing.md) covers the last two,
[Protecting an API](apis.md) what an API does with a token, and [Security](security.md) what a deployment must do.

## Serving it

| With                                                         | Example                                         |
| ------------------------------------------------------------ | ----------------------------------------------- |
| `HttpRouter`                                                 | [`src/router`](../apps/examples/src/router)     |
| `HttpApi`, with an OpenAPI document                          | [`src/http-api`](../apps/examples/src/http-api) |
| any server that takes a `Request` (Bun, Hono, Node adapters) | [`src/web`](../apps/examples/src/web)           |
| Cloudflare Workers                                           | [`src/workers`](../apps/examples/src/workers)   |
| RPC, for admin and back-channel work                         | [`src/rpc`](../apps/examples/src/rpc)           |

All of them are run by the tests. Put the RPC groups behind your own authentication middleware; they carry none.

## Your own sign-in pages

The provider asks for a person by answering with an interaction id. `pages` turns that into a page; you can use any
front end instead. Show `Interactions.show(visit)`, then call one of `signIn`, `keepAccount`, `consent` or `deny`. Each
gives back the same `Answer` an endpoint does, which `HttpEndpoints.respond` turns into a response.

An interaction works once, for an hour, in the browser that started it.

To keep the pages and change how they look, provide your own `Pages`. To keep them and check passwords your own way,
provide your own `Authenticator`.

## Adding a feature

```ts
const Features = Layer.mergeAll(
  AuthorizationCodeGrant.layer,
  RefreshTokenGrant.layer,
  RevocationEndpoint.layer,
  EndSessionEndpoint.layer.pipe(Layer.provide(Logout.layer)),
).pipe(Layer.provideMerge(Provider.layer))
```

A feature adds its endpoint, its part of the discovery document and its rules while the program is built, all at once; two
that add the same name fail. [Features](features.md) says how to add your own. Per-client
settings are the client's registered metadata, under the names the specifications use
(`backchannel_logout_uri`, `subject_type`, `request_uris`).

## Running the image

```sh
docker run --rm effect-oidc wrapping-key > config/wrapping-key
docker run --rm -it effect-oidc hash-password
docker run -p 8080:8080 -v ./config:/config:ro -v data:/data effect-oidc
```

`config/effect-oidc.yaml` is described by [`apps/server/example.yaml`](../apps/server/example.yaml). Put it behind a
proxy that terminates TLS; its cookies are only sent over https. `OIDC_DATABASE_URL` overrides the database
(`sqlite:/data/effect-oidc.db` or `postgres://...`), `OTEL_EXPORTER_OTLP_ENDPOINT` turns on telemetry, and `/healthz`
answers 503 when the database does not.

## Native apps

Register the client as native and public. PKCE with S256 is required and cannot be waived. Redirects may be claimed
https URLs, a private-use scheme containing a dot (`com.example.app:/callback`), or a loopback IP address, whose port is
ignored when matching. `offline_access` gives a refresh token that is replaced on every use; using an old one ends the
whole chain.

## Certification

The suite passing is not a certification. A formal one is a submission to the OpenID Foundation: the results of each
plan published from their hosted suite (it must be able to reach the deployment), the screenshots in
`conformance-results/review`, a signed declaration per profile, and a fee that depends on membership.

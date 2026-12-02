import { assert, layer } from "@effect/vitest"
import { ClientCredentialsGrant } from "@effect-oidc/provider/client-credentials/ClientCredentialsGrant"
import { ClientDocuments } from "@effect-oidc/provider/client-documents/ClientDocuments"
import { ClientKeys } from "@effect-oidc/provider/client-documents/ClientKeys"
import { DeviceGrant } from "@effect-oidc/provider/device/DeviceGrant"
import { JwtAccessToken } from "@effect-oidc/provider/jwt-access-token/JwtAccessToken"
import { KeyBoundTokens } from "@effect-oidc/provider/key-bound-tokens/KeyBoundTokens"
import { PushedRequests } from "@effect-oidc/provider/pushed-requests/PushedRequests"
import { TokenExchangeGrant } from "@effect-oidc/provider/token-exchange/TokenExchangeGrant"
import { Array, Effect, Layer, Schema } from "effect"
import { Site, visitor, type Visitor } from "../support/Browser.ts"
import * as Provider from "../support/Provider.ts"
import { bearer, web } from "../support/Flow.ts"
import { asserted, keyPair, signed } from "../support/Registered.ts"

const Discovered = Schema.Struct({
  authorization_endpoint: Schema.String,
  token_endpoint: Schema.String,
  userinfo_endpoint: Schema.String,
  introspection_endpoint: Schema.String,
  revocation_endpoint: Schema.String,
  end_session_endpoint: Schema.String,
  pushed_authorization_request_endpoint: Schema.String,
})

const decodeDiscovered = Schema.decodeUnknownEffect(Schema.fromJsonString(Discovered))

const discovered = Effect.fnUntraced(function* (ada: Visitor) {
  const reply = yield* ada.get("/.well-known/openid-configuration")

  return yield* decodeDiscovered(reply.body)
})

const forgeries = Effect.gen(function* () {
  const { signing } = yield* keyPair("ours")
  const claims = {
    iss: Provider.issuer,
    sub: "ada",
    aud: "web",
    client_id: "web",
    exp: 4_000_000_000,
  }
  const jwt = yield* signed(signing, claims)
  const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url")
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url")

  return [
    "",
    "x",
    "a.b.c",
    "%%%",
    "\u0000ÿ",
    "A".repeat(20_000),
    jwt,
    `${header}.${payload}.`,
    jwt.split(".").slice(0, 2).join("."),
  ]
})

const path = (url: string) => new URL(url).pathname

const HEADER_SAFE = /^[\x20-\x7e]*$/

const DEVICE = "urn:ietf:params:oauth:grant-type:device_code"
const CIBA = "urn:openid:params:grant-type:ciba"
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
const ACCESS = "urn:ietf:params:oauth:token-type:access_token"

const statusesFor = Effect.fnUntraced(function* (ada: Visitor, forged: string) {
  const at = yield* discovered(ada)
  const token = path(at.token_endpoint)
  const authorize = (extra: Readonly<Record<string, string>>) =>
    `${path(at.authorization_endpoint)}?${new URLSearchParams({
      client_id: "web",
      response_type: "code",
      scope: "openid",
      ...extra,
    })}`
  const inHeaders = HEADER_SAFE.test(forged)
    ? [
        ada.get(path(at.userinfo_endpoint), bearer(forged)),
        ada.get(path(at.userinfo_endpoint), { authorization: `DPoP ${forged}`, dpop: forged }),
        ada.post(
          token,
          { grant_type: "authorization_code", code: forged },
          { ...web, dpop: forged },
        ),
        ada.post(token, { grant_type: "client_credentials" }, { authorization: `Basic ${forged}` }),
      ]
    : []
  const asked = [
    ...inHeaders,
    ada.post(token, { grant_type: "authorization_code", code: forged }, web),
    ada.post(token, { grant_type: "refresh_token", refresh_token: forged }, web),
    ada.post(token, { grant_type: DEVICE, device_code: forged }, web),
    ada.post(token, { grant_type: CIBA, auth_req_id: forged }, web),
    ada.post(
      token,
      { grant_type: EXCHANGE, subject_token: forged, subject_token_type: ACCESS },
      web,
    ),
    ada.post(token, { grant_type: "client_credentials", client_id: "web", ...asserted(forged) }),
    ada.post(path(at.introspection_endpoint), { token: forged }, web),
    ada.post(path(at.revocation_endpoint), { token: forged }, web),
    ada.get(`${path(at.end_session_endpoint)}?${new URLSearchParams({ id_token_hint: forged })}`),
    ada.get(authorize({ request: forged })),
    ada.get(authorize({ request_uri: forged })),
    ada.get(authorize({ id_token_hint: forged, prompt: "none" })),
    ada.post(path(at.pushed_authorization_request_endpoint), { request: forged }, web),
  ]
  const replies = yield* Effect.all(asked, { concurrency: 1 })

  return replies.map(({ status }) => status)
})

const Everything = Site.layer.pipe(
  Layer.provideMerge(
    Layer.mergeAll(
      PushedRequests.layer(),
      KeyBoundTokens.layer(),
      JwtAccessToken.layer(),
      TokenExchangeGrant.layer,
      ClientCredentialsGrant.layer,
      DeviceGrant.layer,
    ).pipe(
      Layer.provide(ClientKeys.layer),
      Layer.provide(ClientDocuments.layer),
      Layer.provideMerge(Provider.layer()),
    ),
  ),
)

layer(Everything, { timeout: "60 seconds" })("a forged or broken credential", (it) => {
  it.effect("is refused, never answered as an outage", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const all = yield* forgeries
      const statuses = yield* Effect.forEach(all, (forged) => statusesFor(ada, forged))
      const outages = Array.filter(Array.flatten(statuses), (status) => status >= 500)

      assert.deepStrictEqual(outages, [])
      assert.isTrue(Array.flatten(statuses).every((status) => status >= 200 && status !== 404))
    }),
  )
})

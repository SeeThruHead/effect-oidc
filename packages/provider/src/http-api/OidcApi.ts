import { Endpoints, type Method } from "../endpoint/Endpoint.ts"
import * as Features from "../feature/Features.ts"
import { TokenResponse } from "../token/TokenIssuer.ts"
import { HttpOptions } from "../http/HttpOptions.ts"
import * as HttpEndpoints from "../http/HttpEndpoints.ts"
import { Effect, Schema } from "effect"
import {
  HttpApi,
  HttpApiBuilder,
  HttpApiEndpoint,
  HttpApiGroup,
  HttpApiSchema,
  OpenApi,
} from "effect/http-api"

export const OAuthFailure = Schema.Struct({
  error: Schema.String,
  error_description: Schema.optionalKey(Schema.String),
})

const badRequest = OAuthFailure.pipe(HttpApiSchema.status(400))

const unauthorized = OAuthFailure.pipe(HttpApiSchema.status(401))

const AuthorizationQuery = {
  client_id: Schema.String,
  response_type: Schema.String,
  redirect_uri: Schema.String,
  scope: Schema.optional(Schema.String),
  state: Schema.optional(Schema.String),
  nonce: Schema.optional(Schema.String),
  code_challenge: Schema.optional(Schema.String),
  code_challenge_method: Schema.optional(Schema.Literal("S256")),
  prompt: Schema.optional(Schema.String),
  max_age: Schema.optional(Schema.String),
  login_hint: Schema.optional(Schema.String),
  id_token_hint: Schema.optional(Schema.String),
  acr_values: Schema.optional(Schema.String),
  claims: Schema.optional(Schema.String),
  response_mode: Schema.optional(Schema.String),
}

const TokenForm = Schema.Struct({
  grant_type: Schema.String,
  code: Schema.optional(Schema.String),
  redirect_uri: Schema.optional(Schema.String),
  code_verifier: Schema.optional(Schema.String),
  refresh_token: Schema.optional(Schema.String),
  scope: Schema.optional(Schema.String),
  client_id: Schema.optional(Schema.String),
  client_secret: Schema.optional(Schema.String),
}).pipe(HttpApiSchema.asFormUrlEncoded())

const Redirected = HttpApiSchema.Empty(303)

export class OidcGroup extends HttpApiGroup.make("oidc")
  .add(
    HttpApiEndpoint.get("discovery", "/.well-known/openid-configuration", {
      success: Schema.JsonObject,
    }),
    HttpApiEndpoint.get("jwks", "/jwks", { success: Schema.JsonObject }),
    HttpApiEndpoint.get("authorization", "/authorize", {
      payload: AuthorizationQuery,
      success: Redirected,
      error: badRequest,
    }),
    HttpApiEndpoint.post("authorizationByForm", "/authorize", {
      payload: Schema.Struct(AuthorizationQuery).pipe(HttpApiSchema.asFormUrlEncoded()),
      success: Redirected,
      error: badRequest,
    }),
    HttpApiEndpoint.post("token", "/token", {
      payload: TokenForm,
      success: TokenResponse,
      error: [badRequest, unauthorized],
    }),
    HttpApiEndpoint.get("userinfo", "/userinfo", {
      success: Schema.JsonObject,
      error: unauthorized,
    }),
    HttpApiEndpoint.post("userinfoByForm", "/userinfo", {
      payload: Schema.Struct({ access_token: Schema.optional(Schema.String) }).pipe(
        HttpApiSchema.asFormUrlEncoded(),
      ),
      success: Schema.JsonObject,
      error: unauthorized,
    }),
  )
  .annotateMerge(OpenApi.annotations({ title: "OpenID Connect" })) {}

export const servedNames: ReadonlyArray<string> = [
  "discovery",
  "jwks",
  "authorization",
  "token",
  "userinfo",
]

export class OidcApi extends HttpApi.make("oidc").add(OidcGroup) {}

const makeHandler = Effect.gen(function* () {
  const endpoints = yield* Features.view(Endpoints)
  const options = yield* HttpOptions

  return Effect.fnUntraced(function* (name: string, method: Method) {
    const endpoint = yield* endpoints
      .find(name)
      .pipe(Effect.flatMap(Effect.fromOption), Effect.orDie)

    return yield* HttpEndpoints.handle(endpoint, method, options)
  })
})

export const layer = HttpApiBuilder.group(
  OidcApi,
  "oidc",
  Effect.fn(function* (handlers) {
    const handle = yield* makeHandler

    return handlers
      .handleRaw("discovery", () => handle("discovery", "GET"))
      .handleRaw("jwks", () => handle("jwks", "GET"))
      .handleRaw("authorization", () => handle("authorization", "GET"))
      .handleRaw("authorizationByForm", () => handle("authorization", "POST"))
      .handleRaw("token", () => handle("token", "POST"))
      .handleRaw("userinfo", () => handle("userinfo", "GET"))
      .handleRaw("userinfoByForm", () => handle("userinfo", "POST"))
  }),
)

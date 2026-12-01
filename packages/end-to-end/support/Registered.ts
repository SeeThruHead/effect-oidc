import type { ClaimSet } from "@effect-oidc/provider/account/Claims"
import { Effect, Redacted, Schema } from "effect"
import { Jwk, Jwt } from "effect/jose"
import type { Reply, Visitor } from "./Browser.ts"
import { callback, issuer, registrationToken } from "./Provider.ts"

export const Registration = Schema.Struct({
  client_id: Schema.String,
  client_secret: Schema.optionalKey(Schema.String),
  registration_access_token: Schema.String,
  registration_client_uri: Schema.String,
})

export const registrationIn = Schema.decodeUnknownEffect(Registration)

const asJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json))

export const sendJson = (
  visitor: Visitor,
  method: "POST" | "PUT",
  url: string,
  body: Schema.Json,
  token: string,
) =>
  visitor.send(url, {
    method,
    headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
    body: asJson(body),
  })

export const attempt = (visitor: Visitor, metadata: ClaimSet): Effect.Effect<Reply> =>
  sendJson(
    visitor,
    "POST",
    "/register",
    { redirect_uris: [callback], ...metadata },
    registrationToken,
  )

export const register = Effect.fnUntraced(function* (visitor: Visitor, metadata: ClaimSet = {}) {
  const reply = yield* attempt(visitor, metadata)

  return yield* registrationIn(reply.json)
})

export const keyPair = Effect.fnUntraced(function* (kid: string) {
  const pair = yield* Jwk.generateKeyPair({ algorithm: "ES256", kid })
  const signing = yield* Jwk.importPrivate(pair.privateKey, "ES256")
  const published = yield* Schema.encodeEffect(Schema.toCodecJson(Jwk.PublicJwk))(pair.publicKey)

  return { signing, jwks: { keys: [published] } }
})

export const signed = Effect.fnUntraced(function* (
  key: Jwk.PrivateKey,
  claims: ClaimSet,
  type?: string,
) {
  const token = yield* Jwt.sign(
    Schema.JsonObject,
    claims,
    key,
    type === undefined ? {} : { typ: type },
  )

  return Redacted.value(token)
})

export const assertionFor = (key: Jwk.PrivateKey, client: string, changes: ClaimSet = {}) =>
  signed(key, {
    iss: client,
    sub: client,
    aud: issuer,
    exp: 60,
    jti: "one",
    ...changes,
  })

export const asserted = (token: string) => ({
  client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
  client_assertion: token,
})

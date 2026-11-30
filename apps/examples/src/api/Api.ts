import { Effect, Layer, Redacted, Schema } from "effect"
import { Signature } from "effect/crypto"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { Jwks, Jwt } from "effect/jose"

const Claims = Schema.Struct({ sub: Schema.String, scope: Schema.String })

const tokenIn = (header: string | undefined) =>
  Effect.fromNullishOr(/^Bearer (\S+)$/i.exec(header ?? "")?.[1])

const unauthorized = HttpServerResponse.empty({
  status: 401,
  headers: { "www-authenticate": 'Bearer error="invalid_token"' },
})

const forbidden = HttpServerResponse.empty({
  status: 403,
  headers: { "www-authenticate": 'Bearer error="insufficient_scope"' },
})

export const layer = (policy: { readonly issuer: string; readonly audience: string }) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const router = yield* HttpRouter.HttpRouter
      const keys = yield* Jwks.Jwks
      const signature = yield* Signature.Signature

      const caller = Effect.gen(function* () {
        const { headers } = yield* HttpServerRequest.HttpServerRequest
        const token = yield* tokenIn(headers["authorization"])
        const { claims } = yield* Jwt.verifyWithKeySet(Claims, Redacted.make(token), {
          ...policy,
          algorithms: ["ES256"],
          typ: "at+jwt",
          requiredClaims: ["exp", "sub"],
        })

        return claims
      }).pipe(
        Effect.provideService(Jwks.Jwks, keys),
        Effect.provideService(Signature.Signature, signature),
      )

      const mail = Effect.map(caller, ({ scope, sub }) =>
        scope.split(" ").includes("mail:read")
          ? HttpServerResponse.text(`mail for ${sub}`)
          : forbidden,
      ).pipe(Effect.orElseSucceed(() => unauthorized))

      yield* router.add("GET", "/mail", mail)
    }),
  )

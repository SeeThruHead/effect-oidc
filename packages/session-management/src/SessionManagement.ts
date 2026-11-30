import { AuthorizationFields } from "@effect-oidc/core/Authorization"
import * as Endpoint from "@effect-oidc/core/Endpoint"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { Secrets } from "@effect-oidc/core/Secrets"
import { Effect, Layer } from "effect"
import { Digest } from "effect/crypto"
import { HttpRouter, HttpServerResponse } from "effect/http"
import { page } from "./CheckSession.ts"

const PATH = "/check-session"

const bytesOf = (text: string): Uint8Array => new TextEncoder().encode(text)

const originOf = (uri: string): string => new URL(uri).origin

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const { issuer } = yield* ProviderConfig
    const digest = yield* Digest.Digest
    const secrets = yield* Secrets
    const fields = yield* AuthorizationFields
    const metadata = yield* Endpoint.Metadata
    const router = yield* HttpRouter.HttpRouter

    const sessionState = Effect.fn("SessionManagement.sessionState")(function* (
      client: string,
      origin: string,
      session: string,
    ) {
      const salt = yield* secrets.mint((text) => text)
      const hash = yield* digest.digestHex(
        Digest.sha256,
        bytesOf([client, origin, session, salt].join(" ")),
      )

      return { session_state: `${hash}.${salt}` }
    })

    yield* fields.add("session_state", ({ client, request, session }) =>
      sessionState(client.id, originOf(request.target.redirectUri), session.id),
    )
    yield* metadata.add(
      "session_management",
      Effect.succeed({ check_session_iframe: `${issuer}${PATH}` }),
    )
    yield* router.add(
      "GET",
      PATH,
      HttpServerResponse.text(page, {
        contentType: "text/html; charset=utf-8",
        headers: { "cache-control": "public, max-age=300" },
      }),
    )
  }),
)

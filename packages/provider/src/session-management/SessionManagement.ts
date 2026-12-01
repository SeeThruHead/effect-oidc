import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import { AuthorizationFields } from "../authorization/Authorization.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { Secrets } from "../storage/Secrets.ts"
import { Context, Effect } from "effect"
import { Digest } from "effect/crypto"
import { HttpRouter, HttpServerResponse } from "effect/http"
import { page } from "./CheckSession.ts"

const PATH = "/check-session"

const bytesOf = (text: string): Uint8Array => new TextEncoder().encode(text)

const originOf = (uri: string): string => new URL(uri).origin

export class SessionManagement extends Context.Service<SessionManagement, Feature>()(
  "@effect-oidc/provider/session-management/SessionManagement",
) {
  static readonly layer = Features.layer(
    SessionManagement,
    Effect.gen(function* () {
      const { issuer } = yield* ProviderConfig
      const digest = yield* Digest.Digest
      const secrets = yield* Secrets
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

      yield* router.add(
        "GET",
        PATH,
        HttpServerResponse.text(page, {
          contentType: "text/html; charset=utf-8",
          headers: { "cache-control": "public, max-age=300" },
        }),
      )

      return [
        AuthorizationFields.entry("session_state", ({ client, request, session }) =>
          sessionState(client.id, originOf(request.target.redirectUri), session.id),
        ),
        Endpoint.Metadata.entry(
          "session_management",
          Effect.succeed({ check_session_iframe: `${issuer}${PATH}` }),
        ),
      ]
    }),
  )
}

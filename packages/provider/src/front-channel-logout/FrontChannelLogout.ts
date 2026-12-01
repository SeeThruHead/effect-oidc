import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import type { Client } from "../client/Client.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import type { SessionId } from "../identifier/Ids.ts"
import { WebUrl } from "../identifier/Uris.ts"
import { Logout, LogoutSteps } from "../logout/Logout.ts"
import { Context, Effect, Option, Schema } from "effect"

const decodeSettings = Schema.decodeUnknownOption(
  Schema.Struct({ frontchannel_logout_uri: WebUrl }),
)

const frameFor = (issuer: string, session: SessionId, client: Client): Option.Option<string> =>
  Option.map(decodeSettings(client.metadata), (settings) => {
    const url = new URL(settings.frontchannel_logout_uri)
    const parameters = new URLSearchParams([
      ...url.searchParams.entries(),
      ["iss", issuer],
      ["sid", session],
    ])

    return `${url.origin}${url.pathname}?${parameters.toString()}`
  })

export class FrontChannelLogout extends Context.Service<FrontChannelLogout, Feature>()(
  "@effect-oidc/provider/front-channel-logout/FrontChannelLogout",
) {
  static readonly layer = Features.layer(
    FrontChannelLogout,
    Effect.gen(function* () {
      const { issuer } = yield* ProviderConfig
      yield* Logout

      return [
        LogoutSteps.entry("frontchannel", ({ left }) =>
          Effect.succeed(
            left.flatMap(({ client, sessions }) =>
              sessions.flatMap((session) => Option.toArray(frameFor(issuer, session, client))),
            ),
          ),
        ),
        Endpoint.Metadata.entry(
          "frontchannel_logout",
          Effect.succeed({
            frontchannel_logout_supported: true,
            frontchannel_logout_session_supported: true,
          }),
        ),
      ]
    }),
  )
}

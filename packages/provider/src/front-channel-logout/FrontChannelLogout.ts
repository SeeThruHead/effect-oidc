import type { Client } from "../client/Client.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import type { Session } from "../session/Sessions.ts"
import { WebUrl } from "../identifier/Uris.ts"
import { Logout } from "../logout/Logout.ts"
import { Effect, Layer, Option, Schema } from "effect"

const decodeSettings = Schema.decodeUnknownOption(
  Schema.Struct({ frontchannel_logout_uri: WebUrl }),
)

const frameFor = (issuer: string, session: Session, client: Client): Option.Option<string> =>
  Option.map(decodeSettings(client.metadata), (settings) => {
    const url = new URL(settings.frontchannel_logout_uri)
    const parameters = new URLSearchParams([
      ...url.searchParams.entries(),
      ["iss", issuer],
      ["sid", session.id],
    ])

    return `${url.origin}${url.pathname}?${parameters.toString()}`
  })

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const { issuer } = yield* ProviderConfig
    const logout = yield* Logout
    const metadata = yield* Endpoint.Metadata

    yield* logout.steps.add("frontchannel", ({ clients, session }) =>
      Effect.succeed(
        clients.flatMap((client) => Option.toArray(frameFor(issuer, session, client))),
      ),
    )
    yield* metadata.add(
      "frontchannel_logout",
      Effect.succeed({
        frontchannel_logout_supported: true,
        frontchannel_logout_session_supported: true,
      }),
    )
  }),
)

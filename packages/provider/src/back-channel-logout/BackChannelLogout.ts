import * as Endpoint from "../endpoint/Endpoint.ts"
import { WebUrl } from "../identifier/Uris.ts"
import { Logout, LogoutStepFailed, type LogoutStep } from "../logout/Logout.ts"
import { Effect, Layer, Option, Schema } from "effect"
import { LogoutTokens } from "./LogoutTokens.ts"
import { Outbox } from "./Outbox.ts"

const decodeSettings = Schema.decodeUnknownOption(Schema.Struct({ backchannel_logout_uri: WebUrl }))

const Step = Layer.effectDiscard(
  Effect.gen(function* () {
    const logout = yield* Logout
    const outbox = yield* Outbox
    const metadata = yield* Endpoint.Metadata

    const notify: LogoutStep = Effect.fn("BackChannelLogout.notify")(
      function* ({ clients, session }) {
        const deliveries = clients.flatMap((client) =>
          Option.toArray(decodeSettings(client.metadata)).map((settings) => ({
            client: client.id,
            uri: settings.backchannel_logout_uri,
            account: session.signIn.account,
            session: session.id,
          })),
        )
        yield* outbox.add(deliveries)

        return []
      },
      Effect.mapError((cause) => new LogoutStepFailed({ cause })),
    )

    yield* logout.steps.add("backchannel", notify)
    yield* metadata.add(
      "backchannel_logout",
      Effect.succeed({
        backchannel_logout_supported: true,
        backchannel_logout_session_supported: true,
      }),
    )
  }),
)

export const layer = Layer.mergeAll(Step, Outbox.layerWorker).pipe(
  Layer.provide(Outbox.layer),
  Layer.provide(LogoutTokens.layer),
)

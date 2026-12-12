import type { Client } from "../../client/Client.ts"
import type { Presented } from "../../client/ClientAuthentication.ts"
import { ClientId } from "../../identifier/Ids.ts"
import { OAuthError, orServerError } from "../../endpoint/OAuthError.ts"
import * as Outbox from "../../storage/Outbox.ts"
import { Parameters } from "../../endpoint/Parameters.ts"
import { Secrets } from "../../storage/Secrets.ts"
import { TokenResponse } from "../../token/TokenIssuer.ts"
import * as Polling from "../../polling/Polling.ts"
import { Context, Duration, Effect, Layer, Option, Schedule, Schema } from "effect"
import * as Delivery from "./Delivery.ts"
import { Requests } from "./Requests.ts"

const REQUEST_CLAIM = "urn:openid:params:jwt:claim:auth_req_id"

const Push = Schema.Struct({
  client: ClientId,
  id: Schema.String,
  token: Schema.String,
  event: Schema.Literals(["Answered", "RanOut"]),
})
export type Push = typeof Push.Type

const nothingPresented: Presented = {
  authorization: Option.none(),
  parameters: Parameters.make({}),
  proofs: {},
}

const again = { times: 2, schedule: Schedule.spaced(Duration.seconds(2)) }

const encode = Schema.encodeEffect(Schema.toCodecJson(TokenResponse))

const refusal = (id: string, error: string): Schema.Json => ({ auth_req_id: id, error })

const told = (id: string, error: string) => Effect.succeedSome(refusal(id, error))

const isServerError = OAuthError.isAnyOf(["ServerError"])

const isOverAlready = OAuthError.isAnyOf(["ExpiredToken", "InvalidGrant"])

const isDenied = OAuthError.isAnyOf(["AccessDenied"])

const settled = (id: string, error: OAuthError) => {
  if (isServerError(error)) return Effect.fail(error)
  if (isOverAlready(error)) return Effect.succeedNone

  return told(id, isDenied(error) ? "access_denied" : "transaction_failed")
}

export class Pushes extends Context.Service<Pushes, Outbox.Outbox<Push>>()(
  "@effect-oidc/provider/approval/Pushes",
) {
  static readonly layer = Layer.effect(
    Pushes,
    Effect.gen(function* () {
      const { recipient, send } = yield* Delivery.make("push")
      const redeem = yield* Polling.makeExchange
      const requests = yield* Requests
      const secrets = yield* Secrets

      const tokensFor = Effect.fnUntraced(function* (client: Client, id: string) {
        const key = yield* secrets.hash(id)
        const seen = yield* requests.approved(key, client.id)
        const response = yield* redeem({
          client,
          presented: nothingPresented,
          seen,
          poll: orServerError(requests.poll(key, client.id, seen)),
          pushedWith: { [REQUEST_CLAIM]: id },
        })

        return yield* encode({ ...response, auth_req_id: id })
      }, orServerError)

      const answerFor = (client: Client, id: string) =>
        tokensFor(client, id).pipe(
          Effect.asSome,
          Effect.catch((error) => settled(id, error)),
        )

      const lateFor = Effect.fnUntraced(function* (id: string) {
        const key = yield* secrets.hash(id)
        const isUnanswered = yield* requests.isUnanswered(key)

        return isUnanswered ? Option.some(refusal(id, "expired_token")) : Option.none()
      })

      const deliver = Effect.fn("Pushes.deliver")(function* (push: Push) {
        const { event, id, token } = push
        const found = yield* recipient(push.client)
        if (Option.isNone(found)) return

        const { address, client } = found.value
        const body = yield* event === "Answered" ? answerFor(client, id) : lateFor(id)
        if (Option.isNone(body)) return

        yield* Effect.retry(send(address, token, body.value), again)
      })

      const outbox = yield* Outbox.make({ name: "ciba-pushes", payload: Push, deliver })

      return Pushes.of(outbox)
    }),
  )

  static readonly layerWorker = Layer.effectDiscard(Effect.flatMap(Pushes, ({ start }) => start))
}

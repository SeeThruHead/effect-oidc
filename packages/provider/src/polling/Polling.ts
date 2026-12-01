import type { ClaimSet } from "../account/Claims.ts"
import type { Client } from "../client/Client.ts"
import type { Presented } from "../client/ClientAuthentication.ts"
import { Grants } from "../grant/Grants.ts"
import type { GrantId } from "../identifier/Ids.ts"
import {
  AccessDenied,
  AuthorizationPending,
  ExpiredToken,
  InvalidGrant,
  SlowDown,
  orServerError,
  type ServerError,
} from "../endpoint/OAuthError.ts"
import { TokenIssuer } from "../token/TokenIssuer.ts"
import { Effect, Option } from "effect"

export type Outcome = "Denied" | "Expired" | "Pending" | "Redeemed" | "TooSoon" | "Unknown"

export const invalidGrant = new InvalidGrant({ description: "the code is not valid" })

const refusals = {
  Pending: new AuthorizationPending({ description: "nobody has answered yet" }),
  TooSoon: new SlowDown({ description: "wait longer between polls" }),
  Denied: new AccessDenied({ description: "the user declined" }),
  Expired: new ExpiredToken({ description: "the code has run out" }),
  Unknown: invalidGrant,
} as const

export type Asked = {
  readonly client: Client
  readonly presented: Presented
  readonly seen: Option.Option<GrantId>
  readonly poll: Effect.Effect<Outcome, ServerError>
  readonly pushedWith?: ClaimSet
}

const pushing = ({ pushedWith }: Asked) => (pushedWith === undefined ? {} : { pushedWith })

export const makeExchange = Effect.gen(function* () {
  const grants = yield* Grants
  const tokens = yield* TokenIssuer

  const planFor = Effect.fnUntraced(function* (asked: Asked, id: GrantId) {
    const { client, presented } = asked
    const grant = yield* grants.active(id)
    const plan = yield* tokens.plan({ client, grant, scopes: grant.scopes, presented })

    return { grant, plan }
  })

  return Effect.fn("Polling.exchange")(
    function* (asked: Asked) {
      const planned = yield* Effect.transposeOption(
        Option.map(asked.seen, (id) => planFor(asked, id)),
      )
      const outcome = yield* asked.poll
      if (outcome !== "Redeemed") return yield* refusals[outcome]

      const { grant, plan } = yield* Effect.fromOption(planned)

      return yield* tokens.issue({ client: asked.client, grant, plan, ...pushing(asked) })
    },
    Effect.catchTag(["GrantRefused", "AccountGone", "NoSuchElementError"], () =>
      Effect.fail(invalidGrant),
    ),
    orServerError,
  )
})

import { Endings } from "@effect-oidc/provider/account/Endings"
import { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import * as Table from "@effect-oidc/provider/storage/Table"
import { Email } from "../users/User.ts"
import { Users } from "../users/Users.ts"
import { Context, DateTime, Effect, Layer, Option, Schema, type Duration } from "effect"

export const LinkToken = Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]{43}$/)).pipe(
  Schema.brand("LinkToken"),
)
export type LinkToken = typeof LinkToken.Type

export const Purpose = Schema.Literals(["setup", "invite", "sign-in"])
export type Purpose = typeof Purpose.Type

const Link = Schema.Struct({
  account: AccountId,
  purpose: Purpose,
  asOf: Schema.Int.pipe(Schema.withDecodingDefaultKey(Effect.succeed(0))),
  expiresAt: Schema.DateTimeUtc,
  sentTo: Schema.optionalKey(Email),
})
export type Link = typeof Link.Type

export class LinkGone extends Schema.TaggedError<LinkGone, { readonly brand: unique symbol }>()(
  "LinkGone",
  {},
) {
  override get message() {
    return "this link was already used or has run out; ask for another"
  }

  get problemPage() {
    return { code: "link_gone", status: 410 }
  }
}

export class LinksUnavailable extends Schema.TaggedError<
  LinksUnavailable,
  { readonly brand: unique symbol }
>()("LinksUnavailable", { cause: Schema.Defect() }) {}

const isGone = Schema.is(LinkGone)

const settle = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (error) =>
    isGone(error) ? error : new LinksUnavailable({ cause: error }),
  )

export class OneTimeLinks extends Context.Service<
  OneTimeLinks,
  {
    readonly make: (
      account: AccountId,
      purpose: Purpose,
      lifetime: Duration.Duration,
      sentTo?: Email,
    ) => Effect.Effect<LinkToken, LinksUnavailable>
    readonly use: (token: LinkToken) => Effect.Effect<Link, LinkGone | LinksUnavailable>
  }
>()("@effect-oidc/product/OneTimeLinks") {
  static readonly layer = Layer.effect(
    OneTimeLinks,
    Effect.gen(function* () {
      const endings = yield* Endings
      const users = yield* Users
      const secrets = yield* Secrets
      const table = yield* Table.makeSecret("one-time-links", Link)

      const make = Effect.fn("OneTimeLinks.make")(
        function* (
          account: AccountId,
          purpose: Purpose,
          lifetime: Duration.Duration,
          sentTo?: Email,
        ) {
          const token = yield* secrets.mint((text) => LinkToken.make(text))
          const now = yield* DateTime.now
          const expiresAt = DateTime.addDuration(now, lifetime)
          const { times: asOf } = yield* endings.of(account)
          const link = { account, purpose, asOf, expiresAt, ...(sentTo ? { sentTo } : {}) }
          yield* table.insert(token, link, { expiresAt })

          return token
        },
        Effect.mapError((cause) => new LinksUnavailable({ cause })),
      )

      const use = Effect.fn("OneTimeLinks.use")(function* (token: LinkToken) {
        const found = yield* table.find(token)
        const taken = yield* table.remove(token)
        const now = yield* DateTime.now
        const live = Option.filter(found, ({ expiresAt }) => DateTime.isLessThan(now, expiresAt))
        if (!taken || Option.isNone(live)) return yield* new LinkGone()

        const { times } = yield* endings.of(live.value.account)
        if (live.value.asOf < times) return yield* new LinkGone()
        const { account, sentTo } = live.value
        if (sentTo !== undefined) yield* users.confirmEmail(account, sentTo)

        return live.value
      }, settle)

      return OneTimeLinks.of({ make, use })
    }),
  ).pipe(Layer.provide(Endings.layer))
}

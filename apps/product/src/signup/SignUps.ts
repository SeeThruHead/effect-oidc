import type { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { groupOf } from "@effect-oidc/provider/http/ClientAddress"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import * as Table from "@effect-oidc/provider/storage/Table"
import { Tries } from "@effect-oidc/provider/tries/Tries"
import { Context, DateTime, Duration, Effect, Layer, Option, Order, Schema } from "effect"
import { Refused } from "../api/Contract.ts"
import { Settings } from "../app/Settings.ts"
import { AuditEvent, AuditLog, fromInside, type Seen } from "../audit/AuditLog.ts"
import { LinkToken } from "../links/OneTimeLinks.ts"
import { GroupId, Profile, type User } from "../users/User.ts"
import { Users } from "../users/Users.ts"

const ALL = "all"

const OPEN_LIMIT = { most: 5, within: Duration.hours(1) }

export const SignUpLinkId = Schema.String.pipe(Schema.brand("SignUpLinkId"))
export type SignUpLinkId = typeof SignUpLinkId.Type

export const SignUpOffer = Schema.Struct({
  uses: Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: 100 })),
  days: Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: 90 })),
  groups: Schema.Array(GroupId),
})
export type SignUpOffer = typeof SignUpOffer.Type

export const SignUpLink = Schema.Struct({
  id: SignUpLinkId,
  usesLeft: Schema.Int,
  groups: Schema.Array(GroupId),
  expiresAt: Schema.DateTimeUtc,
})
export type SignUpLink = typeof SignUpLink.Type

export const Newcomer = Schema.Struct({
  username: Profile.fields.username,
  firstName: Profile.fields.firstName,
  lastName: Profile.fields.lastName,
})
export type Newcomer = typeof Newcomer.Type

export class SignUpsUnavailable extends Schema.TaggedError<
  SignUpsUnavailable,
  { readonly brand: unique symbol }
>()("SignUpsUnavailable", { cause: Schema.Defect() }) {}

export type SignUpError = Refused | SignUpsUnavailable

const isRefused = Schema.is(Refused)

const settle = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (error) =>
    isRefused(error) ? error : new SignUpsUnavailable({ cause: error }),
  )

const gone = new Refused({ reason: "this sign-up link was used up or has run out" })

const closed = new Refused({ reason: "ask for a sign-up link" })

const tooMany = new Refused({ reason: "too many sign-ups from here; try later" })

const nameTaken = new Refused({ reason: "that username belongs to someone else" })

const soonestFirst = Order.mapInput(DateTime.Order, (link: SignUpLink) => link.expiresAt)

const spend = (link: SignUpLink) =>
  link.usesLeft > 0
    ? { value: { ...link, usesLeft: link.usesLeft - 1 }, result: Option.some(link) }
    : { value: link, result: Option.none<SignUpLink>() }

const giveBack = (link: SignUpLink) => ({
  value: { ...link, usesLeft: link.usesLeft + 1 },
  result: undefined,
})

export class SignUps extends Context.Service<
  SignUps,
  {
    readonly isOpen: boolean
    readonly offer: (by: AccountId, wanted: SignUpOffer) => Effect.Effect<LinkToken, SignUpError>
    readonly links: Effect.Effect<ReadonlyArray<SignUpLink>, SignUpsUnavailable>
    readonly withdraw: (by: AccountId, id: SignUpLinkId) => Effect.Effect<void, SignUpsUnavailable>
    readonly byLink: (
      token: LinkToken,
      newcomer: Newcomer,
      seen: Seen,
    ) => Effect.Effect<User, SignUpError>
    readonly openly: (newcomer: Newcomer, seen: Seen) => Effect.Effect<User, SignUpError>
  }
>()("@effect-oidc/product/SignUps") {
  static readonly layer = Layer.effect(
    SignUps,
    Effect.gen(function* () {
      const { openSignUp } = yield* Settings
      const audit = yield* AuditLog
      const tries = yield* Tries
      const secrets = yield* Secrets
      const users = yield* Users
      const table = yield* Table.make("sign-up-links", SignUpLink)

      const add = Effect.fnUntraced(
        function* (newcomer: Newcomer, groups: ReadonlyArray<GroupId>, seen: Seen) {
          const user = yield* users.create({
            ...newcomer,
            emailVerified: false,
            admin: false,
            disabled: false,
            groups,
            claims: {},
          })
          yield* audit.append(AuditEvent.cases.SignedUp.make({}), user.id, seen)

          return user
        },
        Effect.catchTag("NameTaken", () => Effect.fail(nameTaken)),
      )

      const offer = Effect.fn("SignUps.offer")(function* (by: AccountId, wanted: SignUpOffer) {
        const token = yield* secrets.mint((text) => LinkToken.make(text))
        const hash = yield* secrets.hash(token)
        const now = yield* DateTime.now
        const expiresAt = DateTime.addDuration(now, Duration.days(wanted.days))
        const link: SignUpLink = {
          id: SignUpLinkId.make(hash),
          usesLeft: wanted.uses,
          groups: wanted.groups,
          expiresAt,
        }
        yield* table.insert(hash, link, { expiresAt, tags: [ALL] })
        yield* audit.append(AuditEvent.cases.SignUpLinkChanged.make({}), by, fromInside)

        return token
      }, settle)

      const spendUse = Effect.fnUntraced(function* (id: SignUpLinkId) {
        const spent = yield* table.change(id, spend)
        const now = yield* DateTime.now
        const live = Option.filter(Option.flatten(spent), ({ expiresAt }) =>
          DateTime.isLessThan(now, expiresAt),
        )
        if (Option.isNone(live)) return yield* gone

        return live.value
      })

      const byLink = Effect.fn("SignUps.byLink")(function* (
        token: LinkToken,
        newcomer: Newcomer,
        seen: Seen,
      ) {
        const hash = yield* secrets.hash(token)
        const { groups, id } = yield* spendUse(SignUpLinkId.make(hash))

        return yield* Effect.tapError(add(newcomer, groups, seen), () => table.change(id, giveBack))
      }, settle)

      const openly = Effect.fn("SignUps.openly")(function* (newcomer: Newcomer, seen: Seen) {
        if (!openSignUp) return yield* closed
        const name = `sign-up ${groupOf(seen.address)}`
        const mayTry = yield* tries.allows([{ ...OPEN_LIMIT, name }])
        if (!mayTry) return yield* tooMany

        return yield* add(newcomer, [], seen)
      }, settle)

      return SignUps.of({
        isOpen: openSignUp,
        offer,
        links: table.tagged(ALL).pipe(
          Effect.mapBoth({
            onSuccess: (links) => links.toSorted(soonestFirst),
            onFailure: (cause) => new SignUpsUnavailable({ cause }),
          }),
        ),
        withdraw: (by, id) =>
          table.remove(id).pipe(
            Effect.andThen(
              audit.append(AuditEvent.cases.SignUpLinkChanged.make({}), by, fromInside),
            ),
            Effect.mapError((cause) => new SignUpsUnavailable({ cause })),
          ),
        byLink,
        openly,
      })
    }),
  )
}

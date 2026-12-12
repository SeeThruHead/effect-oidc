import { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import * as Table from "@effect-oidc/provider/storage/Table"
import { Context, DateTime, Effect, Layer, Option, Schema } from "effect"
import { User, type Email, type Profile, type Username } from "./User.ts"

const ALL = "all"

export class UsersUnavailable extends Schema.TaggedError<
  UsersUnavailable,
  { readonly brand: unique symbol }
>()("UsersUnavailable", { cause: Schema.Defect() }) {}

export class NameTaken extends Schema.TaggedError<NameTaken, { readonly brand: unique symbol }>()(
  "NameTaken",
  { field: Schema.Literals(["username", "email"]) },
) {
  override get message() {
    return `this ${this.field} belongs to someone else`
  }
}

export class NoSuchUser extends Schema.TaggedError<NoSuchUser, { readonly brand: unique symbol }>()(
  "NoSuchUser",
  {},
) {}

export type UserError = NameTaken | NoSuchUser | UsersUnavailable

const Holder = Schema.Struct({ id: AccountId })

const isKnown = Schema.is(Schema.Union([NameTaken, NoSuchUser]))

const settle = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (error) =>
    isKnown(error) ? error : new UsersUnavailable({ cause: error }),
  )

const unavailable = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (cause) => new UsersUnavailable({ cause }))

const usernameKey = (username: Username): string => `username ${username}`

const emailKey = (email: Email): string => `email ${email.toLowerCase()}`

type Claimed = { readonly field: "username" | "email"; readonly key: string }

const namesOf = (profile: Profile): ReadonlyArray<Claimed> => [
  { field: "username", key: usernameKey(profile.username) },
  ...(profile.email === undefined
    ? []
    : [{ field: "email" as const, key: emailKey(profile.email) }]),
]

const isMissingFrom =
  (names: ReadonlyArray<Claimed>) =>
  ({ key }: Claimed): boolean =>
    !names.some((other) => other.key === key)

export class Users extends Context.Service<
  Users,
  {
    readonly create: (
      profile: Profile,
      id?: AccountId,
    ) => Effect.Effect<User, NameTaken | UsersUnavailable>
    readonly update: (id: AccountId, profile: Profile) => Effect.Effect<User, UserError>
    readonly confirmEmail: (id: AccountId, address: Email) => Effect.Effect<void, UsersUnavailable>
    readonly remove: (id: AccountId) => Effect.Effect<void, UsersUnavailable>
    readonly find: (id: AccountId) => Effect.Effect<Option.Option<User>, UsersUnavailable>
    readonly named: (username: Username) => Effect.Effect<Option.Option<User>, UsersUnavailable>
    readonly withEmail: (email: Email) => Effect.Effect<Option.Option<User>, UsersUnavailable>
    readonly list: Effect.Effect<ReadonlyArray<User>, UsersUnavailable>
  }
>()("@effect-oidc/product/Users") {
  static readonly layer = Layer.effect(
    Users,
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const table = yield* Table.make("users", User)
      const names = yield* Table.make("user-names", Holder)

      const release = (claimed: ReadonlyArray<Claimed>) =>
        Effect.forEach(claimed, ({ key }) => names.remove(key), { discard: true })

      const claim = Effect.fnUntraced(function* (
        id: AccountId,
        wanted: ReadonlyArray<Claimed>,
        held: ReadonlyArray<Claimed> = [],
      ): Effect.fn.Return<void, NameTaken | UsersUnavailable> {
        const [next, ...rest] = wanted
        if (next === undefined) return

        const isFree = yield* unavailable(names.insert(next.key, { id }, {}))
        if (!isFree) {
          yield* unavailable(release(held))

          return yield* new NameTaken({ field: next.field })
        }
        yield* claim(id, rest, [...held, next])
      })

      const create = Effect.fn("Users.create")(function* (profile: Profile, known?: AccountId) {
        const id = known ?? (yield* secrets.mintId((text) => AccountId.make(text)))
        const createdAt = yield* DateTime.now
        const user: User = { ...profile, id, createdAt }
        yield* claim(id, namesOf(profile))
        yield* unavailable(table.insert(id, user, { tags: [ALL] }))

        return user
      })

      const find = (id: AccountId) => unavailable(table.find(id))

      const existing = Effect.fnUntraced(function* (id: AccountId) {
        const found = yield* find(id)
        if (Option.isNone(found)) return yield* new NoSuchUser()

        return found.value
      })

      const update = Effect.fn("Users.update")(function* (id: AccountId, profile: Profile) {
        const user = yield* existing(id)
        const before = namesOf(user)
        const after = namesOf(profile)
        yield* claim(id, after.filter(isMissingFrom(before)))
        const changed = yield* table.change(id, (current) => {
          const value: User = { id, createdAt: current.createdAt, ...profile }

          return { value, result: value }
        })
        yield* release(before.filter(isMissingFrom(after)))

        return Option.getOrElse(changed, () => user)
      }, settle)

      const confirmEmail = Effect.fn("Users.confirmEmail")(function* (
        id: AccountId,
        address: Email,
      ) {
        yield* table.change(id, (current) => {
          const value: User = {
            ...current,
            emailVerified: current.emailVerified || current.email === address,
          }

          return { value, result: value }
        })
      }, unavailable)

      const remove = Effect.fn("Users.remove")(function* (id: AccountId) {
        const found = yield* table.find(id)
        yield* Effect.transposeOption(Option.map(found, (user) => release(namesOf(user))))
        yield* table.remove(id)
      }, unavailable)

      const holding = Effect.fnUntraced(function* (key: string) {
        const holder = yield* names.find(key)
        const user = yield* Effect.transposeOption(Option.map(holder, ({ id }) => table.find(id)))

        return Option.flatten(user)
      }, unavailable)

      return Users.of({
        create,
        update,
        confirmEmail,
        remove,
        find,
        named: (username) => holding(usernameKey(username)),
        withEmail: (email) => holding(emailKey(email)),
        list: unavailable(table.tagged(ALL)),
      })
    }),
  )
}

import {
  AccountProvider,
  AccountProviderError,
  type Account,
} from "@effect-oidc/provider/account/AccountProvider"
import { Array, Effect, Layer, Option, Record } from "effect"
import { Groups, type Group } from "../groups/Groups.ts"
import { Pictures } from "./Pictures.ts"
import { displayName, type User } from "./User.ts"
import { Users } from "./Users.ts"

type ClaimSet = Account["claims"]

const merged = (sets: ReadonlyArray<ClaimSet>): ClaimSet =>
  Array.reduce(sets, Record.empty<string, ClaimSet[string]>(), (all, each) => ({
    ...all,
    ...each,
  }))

const customClaims = (user: User, groups: ReadonlyArray<Group>): ClaimSet => ({
  ...merged(groups.map((group) => group.claims)),
  ...user.claims,
})

export const claimsOf = (
  user: User,
  groups: ReadonlyArray<Group>,
  picture: Option.Option<string>,
): ClaimSet => ({
  ...customClaims(user, groups),
  name: displayName(user),
  given_name: user.firstName,
  family_name: user.lastName,
  preferred_username: user.username,
  groups: groups.map((group) => group.name),
  ...(Option.isSome(picture) ? { picture: picture.value } : {}),
  ...(user.email === undefined ? {} : { email: user.email, email_verified: user.emailVerified }),
})

export const layer = Layer.effect(
  AccountProvider,
  Effect.gen(function* () {
    const users = yield* Users
    const groups = yield* Groups
    const pictures = yield* Pictures

    const accountOf = Effect.fnUntraced(function* (user: User) {
      const own = yield* groups.among(user.groups)
      const picture = yield* pictures.addressFor(user.id)
      const account: Account = {
        id: user.id,
        claims: claimsOf(user, own, picture),
        scopes: { profile: Record.keys(customClaims(user, own)) },
      }

      return account
    })

    const find = Effect.fn("Accounts.find")(
      function* (id: Account["id"]) {
        const found = yield* users.find(id)
        const enabled = Option.filter(found, (user) => !user.disabled)

        return yield* Effect.transposeOption(Option.map(enabled, accountOf))
      },
      Effect.mapError((cause) => new AccountProviderError({ cause })),
    )

    return AccountProvider.of({ find })
  }),
)

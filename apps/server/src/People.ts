import { AccountProvider } from "@effect-oidc/provider/account/AccountProvider"
import { limitsFor, Tries } from "@effect-oidc/provider/tries/Tries"
import { Authenticator, AuthenticatorError } from "@effect-oidc/provider/pages/Authenticator"
import { Effect, Layer, Option } from "effect"
import { Password } from "effect/crypto"
import { Settings } from "./Settings.ts"

export const layerAccounts = Layer.unwrap(
  Effect.map(Settings, ({ users }) =>
    AccountProvider.layerStatic(
      users.map(({ claims = {}, username }) => ({
        id: username,
        claims: { preferred_username: username, ...claims },
      })),
    ),
  ),
)

export const layerAuthenticator = Layer.effect(
  Authenticator,
  Effect.gen(function* () {
    const { users } = yield* Settings
    const passwords = yield* Password.Password
    const tries = yield* Tries
    const decoy = yield* passwords.hash("nobody has this password")

    const check = Effect.fn("Authenticator.check")(
      function* ({
        address,
        password,
        username,
      }: Parameters<(typeof Authenticator)["Service"]["check"]>[0]) {
        const mayTry = yield* tries.allows(limitsFor({ address, account: username }))
        if (!mayTry) return Option.none()

        const user = users.find((each) => each.username === username)
        const matches = yield* passwords.verify(password, user?.password ?? decoy)
        if (user === undefined || !matches) return Option.none()

        return Option.some({ account: user.username, amr: ["pwd"] })
      },
      Effect.mapError((cause) => new AuthenticatorError({ cause })),
    )

    return Authenticator.of({ check })
  }),
)

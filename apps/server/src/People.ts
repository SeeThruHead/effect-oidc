import { AccountProvider } from "@effect-oidc/provider/account/AccountProvider"
import { Authenticator, AuthenticatorError } from "@effect-oidc/provider/pages/Authenticator"
import { Effect, Layer, Option } from "effect"
import { Password } from "effect/crypto"
import { RateLimiter } from "effect/persistence"
import { Settings } from "./Settings.ts"

const ATTEMPTS = { window: "5 minutes", limit: 10 } as const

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
    const limiter = yield* RateLimiter.RateLimiter
    const decoy = yield* passwords.hash("nobody has this password")

    const check = Effect.fn("Authenticator.check")(
      function* ({
        password,
        username,
      }: Parameters<(typeof Authenticator)["Service"]["check"]>[0]) {
        yield* limiter.consume({ ...ATTEMPTS, key: `sign-in:${username}` })
        const user = users.find((each) => each.username === username)
        const matches = yield* passwords.verify(password, user?.password ?? decoy)
        if (user === undefined || !matches) return Option.none()

        return Option.some({ account: user.username, amr: ["pwd"] })
      },
      Effect.catchTag("RateLimiterError", () => Effect.succeedNone),
      Effect.mapError((cause) => new AuthenticatorError({ cause })),
    )

    return Authenticator.of({ check })
  }),
)

import { assert, layer } from "@effect/vitest"
import { Effect, Option, Redacted, Schema } from "effect"
import { isAlike, medianOf } from "./Timing.ts"
import { NewPassword, Passwords } from "../src/passwords/Passwords.ts"
import { Users } from "../src/users/Users.ts"
import { profile } from "./Domain.ts"
import * as Product from "./Product.ts"

const decodePassword = Schema.decodeEffect(NewPassword)

layer(Product.layerWith({ OIDC_PASSWORDS: "true" }), {
  excludeTestServices: true,
  timeout: "60 seconds",
})("an answer to someone who may not exist", (it) => {
  it.effect("to a password takes about as long either way", () =>
    Effect.gen(function* () {
      const passwords = yield* Passwords
      const users = yield* Users
      const user = yield* users.create(profile("timed"))
      const password = yield* Effect.orDie(decodePassword("a long enough password"))
      yield* passwords.set(user.id, password)
      const attempt = (username: string) => (round: number) =>
        passwords.check({
          username,
          password: Redacted.make(`wrong ${round}`),
          code: "",
          address: Option.some(`192.0.2.${round}`),
        })
      const known = yield* medianOf(attempt("timed"))
      const unknown = yield* medianOf(attempt("nobody-here"))
      yield* Effect.logInfo(`password: ${known} ms known, ${unknown} ms unknown`)

      assert.isTrue(isAlike(known, unknown), `${known} ms and ${unknown} ms`)
    }),
  )
})

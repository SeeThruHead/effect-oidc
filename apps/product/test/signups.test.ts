import { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { assert, layer } from "@effect/vitest"
import { Array, Effect, Result } from "effect"
import { TestClock } from "effect/testing"
import { AuditLog } from "../src/audit/AuditLog.ts"
import { GroupName, Groups } from "../src/groups/Groups.ts"
import { LinkToken } from "../src/links/OneTimeLinks.ts"
import { SignUps } from "../src/signup/SignUps.ts"
import { Username } from "../src/users/User.ts"
import { Users } from "../src/users/Users.ts"
import * as Product from "./Product.ts"

const admin = AccountId.make("an-admin")

const from = { address: "192.0.2.1", agent: "test" }

const newcomer = (name: string) => ({
  username: Username.make(name),
  firstName: "New",
  lastName: "Comer",
})

layer(Product.layer)("sign-up links", (it) => {
  it.effect("add a plain person to the groups they carry", () =>
    Effect.gen(function* () {
      const audit = yield* AuditLog
      const groups = yield* Groups
      const signUps = yield* SignUps
      const group = yield* groups.create(GroupName.make("newcomers"), {})
      const token = yield* signUps.offer(admin, { uses: 1, days: 7, groups: [group.id] })
      const user = yield* signUps.byLink(token, newcomer("ada"), from)
      const events = yield* audit.ofAccount(user.id)

      assert.deepInclude(user, { admin: false, emailVerified: false, groups: [group.id] })
      assert.notProperty(user, "email")
      assert.deepStrictEqual(
        events.map(({ address, event }) => [event._tag, address]),
        [["SignedUp", "192.0.2.1"]],
      )
    }),
  )

  it.effect("work as often as they say, even all at once", () =>
    Effect.gen(function* () {
      const signUps = yield* SignUps
      const users = yield* Users
      const before = yield* users.list
      const token = yield* signUps.offer(admin, { uses: 3, days: 7, groups: [] })
      const tries = yield* Effect.forEach(
        Array.makeBy(8, (index) => newcomer(`racer${index}`)),
        (each) => Effect.result(signUps.byLink(token, each, from)),
        { concurrency: "unbounded" },
      )
      const after = yield* users.list

      assert.strictEqual(tries.filter(Result.isSuccess).length, 3)
      assert.strictEqual(after.length - before.length, 3)
    }),
  )

  it.effect("give a use back when the name was taken", () =>
    Effect.gen(function* () {
      const signUps = yield* SignUps
      const { user } = yield* Product.person("holder")
      const token = yield* signUps.offer(admin, { uses: 1, days: 7, groups: [] })
      const taken = yield* Effect.flip(signUps.byLink(token, newcomer(user.username), from))
      const added = yield* signUps.byLink(token, newcomer("other"), from)

      assert.strictEqual(taken._tag, "Refused")
      assert.strictEqual(added.username, "other")
    }),
  )

  it.effect("stop when withdrawn or run out, and never work when made up", () =>
    Effect.gen(function* () {
      const signUps = yield* SignUps
      const withdrawn = yield* signUps.offer(admin, { uses: 1, days: 1, groups: [] })
      const listed = yield* signUps.links
      yield* Effect.forEach(listed, ({ id }) => signUps.withdraw(admin, id))
      const none = yield* signUps.links
      const late = yield* signUps.offer(admin, { uses: 1, days: 1, groups: [] })
      yield* TestClock.adjust("25 hours")
      const refused = yield* Effect.forEach(
        [withdrawn, late, LinkToken.make("a".repeat(43))],
        (token) => Effect.flip(signUps.byLink(token, newcomer("nobody"), from)),
      )

      assert.isAbove(listed.length, 0)
      assert.deepStrictEqual(none, [])
      assert.isTrue(refused.every(({ _tag }) => _tag === "Refused"))
    }),
  )

  it.effect("are the only way in unless sign-up is open", () =>
    Effect.gen(function* () {
      const signUps = yield* SignUps
      const refused = yield* Effect.flip(signUps.openly(newcomer("stranger"), from))

      assert.isFalse(signUps.isOpen)
      assert.strictEqual(refused._tag, "Refused")
    }),
  )
})

layer(Product.layerWith({ OIDC_OPEN_SIGN_UP: "true" }))("open sign-up", (it) => {
  it.effect("takes a few people from one address, and then no more for a while", () =>
    Effect.gen(function* () {
      const signUps = yield* SignUps
      const tries = yield* Effect.forEach(
        Array.makeBy(6, (index) => newcomer(`stranger${index}`)),
        (each) => Effect.result(signUps.openly(each, from)),
      )
      const elsewhere = yield* signUps.openly(newcomer("another"), {
        ...from,
        address: "192.0.2.2",
      })

      assert.deepStrictEqual(tries.map(Result.isSuccess), [true, true, true, true, true, false])
      assert.deepInclude(elsewhere, { admin: false, groups: [] })
    }),
  )
})

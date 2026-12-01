import { WebUrl } from "@effect-oidc/provider/identifier/Uris"
import { ownedAfter, provision, type Desired, type Owned } from "@effect-oidc/scim/Provisioning"
import { ExternalId, Scim } from "@effect-oidc/scim/Scim"
import { assert, layer } from "@effect/vitest"
import { Effect, Fiber, Layer, Redacted, Ref } from "effect"
import { HttpClient } from "effect/http"
import { TestClock } from "effect/testing"
import * as Reached from "../support/Reached.ts"
import * as Server from "../support/ScimServer.ts"

const target = {
  endpoint: WebUrl.make("https://app.example/scim/"),
  token: Redacted.make("t0ken"),
}

const idOf = (name: string) => ExternalId.make(`id-${name}`)

const person = (name: string, email = `${name}@example.com`) => ({
  externalId: idOf(name),
  userName: name,
  givenName: "Given",
  familyName: "Family",
  displayName: "Given Family",
  email,
})

const nobody: Owned = { people: [], groups: [] }

const everyone: Desired = {
  people: [person("ada"), person("bob", ""), person("cat")],
  groups: [
    {
      externalId: ExternalId.make("g-crew"),
      displayName: "crew",
      members: [idOf("ada"), idOf("cat"), idOf("gone")],
    },
  ],
}

const sync = Effect.fnUntraced(function* (desired: Desired, owned: Owned) {
  const scim = yield* Scim

  return yield* provision({ session: scim.open(target), desired, owned })
})

const reset = Effect.fnUntraced(function* (held: Partial<Server.Held> = {}) {
  const server = yield* Server.ScimServer
  yield* Ref.set(server.held, { Users: [], Groups: [], ...held })
  yield* Ref.set(server.heard, [])
  yield* Ref.set(server.refusing, [])

  return server
})

const namesIn = (held: Server.Held, kind: string) =>
  (held[kind] ?? []).map((each) => each["userName"] ?? each["displayName"])

const activeIn = (held: Server.Held) =>
  (held["Users"] ?? []).map(({ active, userName }) => [userName, active])

layer(Scim.layer.pipe(Layer.provideMerge(Server.layer)))("provisioning", (it) => {
  it.effect("adds people and groups over pages, then finds nothing to do", () =>
    Effect.gen(function* () {
      const server = yield* reset()
      const first = yield* sync(everyone, nobody)
      const held = yield* Ref.get(server.held)
      const second = yield* sync(everyone, ownedAfter(everyone, nobody))
      const heard = yield* Ref.get(server.heard)
      const [crew] = held["Groups"] ?? []
      const inCrew = (held["Users"] ?? []).flatMap(({ id = null, userName }) =>
        userName === "bob" ? [] : [{ value: id }],
      )

      assert.deepStrictEqual([first.changes, first.problems], [4, []])
      assert.strictEqual(second.changes, 0)
      assert.deepStrictEqual(namesIn(held, "Users"), ["ada", "bob", "cat"])
      assert.deepStrictEqual(crew?.["members"], inCrew)
      assert.deepStrictEqual(held["Users"]?.[1]?.["emails"], [])
      assert.isTrue(heard.every(({ authorization }) => authorization === "Bearer t0ken"))
      assert.isTrue(heard.every(({ path }) => path.startsWith("/scim/")))
      assert.isTrue(
        heard
          .filter(({ method }) => method === "POST")
          .every(({ contentType }) => contentType === "application/scim+json"),
      )
    }),
  )

  it.effect("never takes over what is already there under the same name", () =>
    Effect.gen(function* () {
      const server = yield* reset({
        Users: [
          { id: "r90", userName: "ADA" },
          { id: "r91", userName: "bob", externalId: "someone-elses" },
        ],
        Groups: [{ id: "r92", displayName: "Crew" }],
      })
      const crew = { externalId: ExternalId.make("g-crew"), displayName: "crew", members: [] }
      yield* sync({ people: [person("ada"), person("bob")], groups: [crew] }, nobody)
      const { Groups = [], Users = [] } = yield* Ref.get(server.held)

      assert.deepStrictEqual(Groups[0], { id: "r92", displayName: "Crew" })
      assert.strictEqual(Groups[1]?.["externalId"], "g-crew")
      assert.deepStrictEqual(Users.slice(0, 2), [
        { id: "r90", userName: "ADA" },
        { id: "r91", userName: "bob", externalId: "someone-elses" },
      ])
      assert.deepStrictEqual(
        Users.slice(2).map(({ externalId }) => externalId),
        ["id-ada", "id-bob"],
      )
    }),
  )

  it.effect("deactivates whoever leaves, brings them back, and touches nobody else's", () =>
    Effect.gen(function* () {
      const server = yield* reset({
        Users: [{ id: "r80", userName: "theirs", externalId: "theirs", active: true }],
        Groups: [{ id: "r81", displayName: "theirs", externalId: "theirs" }],
      })
      yield* sync(everyone, nobody)
      const owned = ownedAfter(everyone, nobody)
      const fewer = { people: [person("ada")], groups: [] }
      yield* sync(fewer, owned)
      const without = yield* Ref.get(server.held)
      const again = yield* sync(fewer, owned)
      yield* sync(everyone, owned)
      const back = yield* Ref.get(server.held)

      assert.deepStrictEqual(activeIn(without), [
        ["theirs", true],
        ["ada", true],
        ["bob", false],
        ["cat", false],
      ])
      assert.deepStrictEqual(without["Users"]?.[3]?.["emails"], [
        { value: "cat@example.com", primary: true, type: "work" },
      ])
      assert.deepStrictEqual(namesIn(without, "Groups"), ["theirs"])
      assert.strictEqual(again.changes, 0)
      assert.isTrue(activeIn(back).every(([, active]) => active === true))
    }),
  )

  it.effect("changes what differs", () =>
    Effect.gen(function* () {
      const server = yield* reset()
      yield* sync(everyone, nobody)
      const renamed = {
        people: [{ ...person("ada"), userName: "augusta" }, person("bob", ""), person("cat")],
        groups: [
          { externalId: ExternalId.make("g-crew"), displayName: "squad", members: [idOf("bob")] },
        ],
      }
      const outcome = yield* sync(renamed, ownedAfter(everyone, nobody))
      const held = yield* Ref.get(server.held)

      assert.strictEqual(outcome.changes, 2)
      assert.deepStrictEqual(namesIn(held, "Users"), ["augusta", "bob", "cat"])
      assert.deepStrictEqual(namesIn(held, "Groups"), ["squad"])
    }),
  )

  it.effect("reads a bare answer as it is meant", () =>
    Effect.gen(function* () {
      yield* reset({
        Users: [{ id: "r70", userName: "cat", externalId: "id-cat", name: null, emails: null }],
        Groups: [{ id: "r71", displayName: "bare", externalId: "g-bare" }],
      })
      const team = { externalId: ExternalId.make("g-bare"), displayName: "bare", members: [] }
      const bare = { ...person("cat", ""), givenName: "", familyName: "", displayName: "" }
      const outcome = yield* sync({ people: [bare], groups: [team] }, nobody)
      const left = yield* sync({ people: [], groups: [] }, { people: [idOf("cat")], groups: [] })

      assert.strictEqual(outcome.changes, 0)
      assert.strictEqual(left.changes, 1)
    }),
  )

  it.effect("goes on past what the app refuses, and says what it was", () =>
    Effect.gen(function* () {
      const server = yield* reset()
      yield* sync(everyone, nobody)
      yield* Ref.set(server.refusing, ["POST /scim/Users", "DELETE /scim/Groups"])
      const outcome = yield* sync(
        { people: [...everyone.people, person("dan")], groups: [] },
        ownedAfter(everyone, nobody),
      )

      assert.strictEqual(outcome.changes, 0)
      assert.deepStrictEqual(
        outcome.problems.map((problem) => problem.split(":")[0]),
        ["the app could not add dan", "the app could not remove a group"],
      )
    }),
  )

  it.effect("does nothing on half a list, which would add everyone again", () =>
    Effect.gen(function* () {
      const server = yield* reset()
      yield* sync(everyone, nobody)
      yield* Ref.set(server.pageSize, 0)
      const failed = yield* Effect.flip(sync(everyone, nobody))
      yield* Ref.set(server.pageSize, 2)
      const held = yield* Ref.get(server.held)

      assert.include(failed.message, "list its people")
      assert.deepStrictEqual(namesIn(held, "Users"), ["ada", "bob", "cat"])
    }),
  )
})

const Silent = Scim.layer.pipe(
  Layer.provide(Reached.layer),
  Layer.provide(
    Layer.succeed(
      HttpClient.HttpClient,
      HttpClient.make(() => Effect.never),
    ),
  ),
)

layer(Silent)("an app that says nothing", (it) => {
  it.effect("is given up on", () =>
    Effect.gen(function* () {
      const fiber = yield* Effect.forkChild(Effect.flip(sync(everyone, nobody)))
      yield* TestClock.adjust("10 seconds")
      const failed = yield* Fiber.join(fiber)

      assert.strictEqual(failed._tag, "ScimFailed")
    }),
  )
})

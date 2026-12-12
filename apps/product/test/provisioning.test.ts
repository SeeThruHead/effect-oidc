import { AccountId, ClientId } from "@effect-oidc/provider/identifier/Ids"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { RedirectUri, WebUrl } from "@effect-oidc/provider/identifier/Uris"
import {
  ExternalId,
  RemoteId,
  Scim,
  ScimFailed,
  type Person,
  type RemoteUser,
} from "@effect-oidc/scim/Scim"
import { assert, layer } from "@effect/vitest"
import { Context, Effect, Layer, Option, Redacted, Ref } from "effect"
import { TestClock } from "effect/testing"
import { ClientAccess, Clients, type ClientSettings } from "../src/clients/Clients.ts"
import { GroupName, Groups } from "../src/groups/Groups.ts"
import { Sealed } from "../src/passwords/Sealed.ts"
import { AppProvisioning } from "../src/provisioning/AppProvisioning.ts"
import type { GroupId } from "../src/users/User.ts"
import { Users } from "../src/users/Users.ts"
import { profile } from "./Domain.ts"
import * as Product from "./Product.ts"

type Sent = {
  readonly users: ReadonlyArray<Person>
  readonly teams: ReadonlyArray<string>
  readonly tokens: ReadonlyArray<string>
  readonly isDown: boolean
}

const empty: Sent = { users: [], teams: [], tokens: [], isDown: false }

class App extends Context.Service<App, Ref.Ref<Sent>>()("@effect-oidc/product/test/App") {
  static readonly layer = Layer.effect(App, Ref.make(empty))
}

const remoteFor = (person: Person): RemoteUser => ({
  id: RemoteId.make(`r-${person.externalId}`),
  externalId: person.externalId,
  userName: person.userName,
  displayName: person.displayName,
  name: { givenName: person.givenName, familyName: person.familyName },
  emails: [{ value: person.email }],
  active: person.active,
})

const FakeScim = Layer.effect(
  Scim,
  Effect.map(App, (app) =>
    Scim.of({
      open: ({ token }) => ({
        users: Effect.gen(function* () {
          yield* Ref.update(app, (sent) => ({
            ...sent,
            tokens: [...sent.tokens, Redacted.value(token)],
          }))
          const { isDown, users } = yield* Ref.get(app)
          if (isDown) return yield* new ScimFailed({ step: "list its people", cause: "down" })

          yield* TestClock.withLive(Effect.sleep("20 millis"))

          return users.map(remoteFor)
        }),
        groups: Effect.succeed([]),
        createUser: (person) =>
          Effect.as(
            Ref.update(app, (sent) => ({ ...sent, users: [...sent.users, person] })),
            remoteFor(person).id,
          ),
        replaceUser: (id, person) =>
          Ref.update(app, (sent) => ({
            ...sent,
            users: sent.users.map((each) => (remoteFor(each).id === id ? person : each)),
          })),
        createGroup: (team) =>
          Effect.as(
            Ref.update(app, (sent) => ({
              ...sent,
              teams: [...sent.teams, `${team.displayName} ${team.members.length}`],
            })),
            RemoteId.make("r-team"),
          ),
        replaceGroup: () => Effect.void,
        removeGroup: () => Effect.void,
      }),
    }),
  ),
)

const tests = Layer.fresh(AppProvisioning.layer).pipe(
  Layer.provide([FakeScim, Sealed.layer]),
  Layer.provide(Secrets.layer),
  Layer.provideMerge(App.layer),
  Layer.provideMerge(Product.layer),
)

const endpoint = WebUrl.make("https://app.example/scim")

const admin = AccountId.make("an-admin")

const settings = (groups: ReadonlyArray<GroupId>): ClientSettings => ({
  name: "App",
  redirectUris: [RedirectUri.make("https://app.example/cb")],
  postLogoutRedirectUris: [],
  isPublic: false,
  pkce: "Required",
  consent: "Implicit",
  access: ClientAccess.cases.Groups.make({ groups }),
})

const setUp = Effect.fnUntraced(function* (name: string) {
  const app = yield* App
  yield* Ref.set(app, empty)
  const clients = yield* Clients
  const groups = yield* Groups
  const group = yield* groups.create(GroupName.make(name), {})
  const { view } = yield* clients.create(settings([group.id]))
  const provisioning = yield* AppProvisioning
  const save = (token: Option.Option<string>, to = endpoint) =>
    provisioning.save(admin, view.id, { endpoint: to, token: Option.map(token, Redacted.make) })

  return { app, client: view.id, group: group.id, provisioning, save }
})

const lastOf = Effect.fnUntraced(function* (client: ClientId) {
  const provisioning = yield* AppProvisioning
  const target = yield* provisioning.find(client)

  return Option.getOrThrow(Option.flatMap(target, ({ last }) => last))
})

layer(tests)("sending people to an app", (it) => {
  it.effect("sends who may use it, and deactivates whoever may not any more", () =>
    Effect.gen(function* () {
      const { app, client, group, provisioning, save } = yield* setUp("senders")
      const users = yield* Users
      const inside = yield* users.create(profile("in", { groups: [group] }))
      yield* users.create(profile("out"))
      yield* users.create(profile("off", { groups: [group], disabled: true }))
      yield* save(Option.some("t0ken"))
      yield* provisioning.run(client)
      const first = yield* Ref.get(app)
      const last = yield* lastOf(client)
      yield* users.update(inside.id, { ...inside, groups: [] })
      yield* provisioning.runAll
      const second = yield* Ref.get(app)

      assert.deepStrictEqual(
        first.users.map(({ active, externalId }) => [externalId, active]),
        [[ExternalId.make(inside.id), true]],
      )
      assert.deepStrictEqual(first.teams, ["senders 1"])
      assert.deepStrictEqual([last.changes, last.problems], [2, []])
      assert.deepStrictEqual(
        second.users.map(({ active }) => active),
        [false],
      )
      assert.isTrue(first.tokens.every((token) => token === "t0ken"))
    }),
  )

  it.effect("adds each person once, even when two runs start together", () =>
    Effect.gen(function* () {
      const { app, client, group, provisioning, save } = yield* setUp("together")
      const users = yield* Users
      yield* users.create(profile("only", { groups: [group] }))
      yield* save(Option.some("t"))
      yield* Effect.all([provisioning.run(client), provisioning.run(client)], {
        concurrency: "unbounded",
      })
      const sent = yield* Ref.get(app)

      assert.deepStrictEqual(
        sent.users.map(({ userName }) => userName),
        ["only"],
      )
    }),
  )

  it.effect("keeps its token only for the address it was given for", () =>
    Effect.gen(function* () {
      const { app, client, provisioning, save } = yield* setUp("tokens")
      const other = WebUrl.make("https://elsewhere.example/scim")
      const without = yield* Effect.flip(save(Option.none()))
      yield* save(Option.some("first"))
      yield* save(Option.none())
      const moved = yield* Effect.flip(save(Option.none(), other))
      yield* provisioning.run(client)
      const { tokens } = yield* Ref.get(app)
      yield* save(Option.some("second"), other)
      const after = yield* provisioning.find(client)

      assert.deepStrictEqual([without._tag, moved._tag], ["Refused", "Refused"])
      assert.strictEqual(tokens[0], "first")
      assert.deepStrictEqual(
        Option.map(after, (target) => target.endpoint),
        Option.some(other),
      )
    }),
  )

  it.effect("keeps what went wrong for an admin to see", () =>
    Effect.gen(function* () {
      const { app, client, provisioning, save } = yield* setUp("failures")
      yield* Ref.update(app, (sent) => ({ ...sent, isDown: true }))
      yield* save(Option.some("t"))
      yield* provisioning.run(client)
      const { changes, problems } = yield* lastOf(client)

      assert.strictEqual(changes, 0)
      assert.include(problems.join(), "down")
    }),
  )

  it.effect("stops when told to, or when the app is removed", () =>
    Effect.gen(function* () {
      const { client, provisioning, save } = yield* setUp("stops")
      const clients = yield* Clients
      yield* save(Option.some("t"))
      yield* provisioning.stop(admin, client)
      const stopped = yield* provisioning.find(client)
      yield* save(Option.some("t"))
      yield* clients.remove(client)
      yield* provisioning.run(client)
      const gone = yield* provisioning.find(client)

      assert.isTrue(Option.isNone(stopped))
      assert.isTrue(Option.isNone(gone))
    }),
  )
})

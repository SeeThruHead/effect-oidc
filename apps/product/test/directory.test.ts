import { Grants } from "@effect-oidc/provider/grant/Grants"
import { RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { Sessions } from "@effect-oidc/provider/session/Sessions"
import { LdapBroken } from "@effect-oidc/ldap/Connection"
import { Directory, Security, type Entry } from "@effect-oidc/ldap/Directory"
import { FilterText } from "@effect-oidc/ldap/Filter"
import { BunServices } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import {
  ConfigProvider,
  Context,
  DateTime,
  Duration,
  Effect,
  FileSystem,
  Layer,
  Option,
  Redacted,
  Ref,
} from "effect"
import { TestClock } from "effect/testing"
import { SignOut } from "../src/access/SignOut.ts"
import { readDirectorySettings, type DirectorySettings } from "../src/app/DirectorySettings.ts"
import { AuditEvent, AuditLog } from "../src/audit/AuditLog.ts"
import { ClientAccess, Clients } from "../src/clients/Clients.ts"
import { combine, type Plan } from "../src/directory/DirectoryPlan.ts"
import { DirectorySync } from "../src/directory/DirectorySync.ts"
import { GroupName, Groups } from "../src/groups/Groups.ts"
import { Username } from "../src/users/User.ts"
import { Users } from "../src/users/Users.ts"
import { profile } from "./Domain.ts"
import * as Product from "./Product.ts"

const settings: DirectorySettings = {
  host: "ldap.example",
  port: 389,
  security: Security.cases.Plain.make({}),
  dn: "cn=sync",
  password: Redacted.make("p"),
  base: "dc=example",
  people: FilterText.make("(objectClass=person)"),
  groups: FilterText.make("(objectClass=group)"),
  attributes: {
    personId: "entryUUID",
    username: "uid",
    email: "mail",
    firstName: "givenName",
    lastName: "sn",
    groupId: "entryUUID",
    groupName: "cn",
    member: "member",
  },
  adminGroup: Option.some(GroupName.make("admins")),
  emailsVerified: true,
  every: Duration.days(1),
}

type Contents = { readonly people: ReadonlyArray<Entry>; readonly groups: ReadonlyArray<Entry> }

class Shelf extends Context.Service<Shelf, Ref.Ref<Option.Option<Contents>>>()(
  "@effect-oidc/product/test/Shelf",
) {
  static readonly layer = Layer.effect(
    Shelf,
    Ref.make<Option.Option<Contents>>(Option.some({ people: [], groups: [] })),
  )
}

const FakeDirectory = Layer.effect(
  Directory,
  Effect.map(Shelf, (shelf) =>
    Directory.of({
      search: Effect.fnUntraced(function* () {
        const contents = yield* Ref.get(shelf)
        yield* TestClock.withLive(Effect.sleep("5 millis"))
        if (Option.isNone(contents))
          return yield* new LdapBroken({ step: "connecting", cause: "down" })

        return [contents.value.people, contents.value.groups]
      }),
    }),
  ),
)

const syncing = (changes: Partial<DirectorySettings> = {}) =>
  DirectorySync.layer({ ...settings, ...changes }).pipe(
    Layer.provide([FakeDirectory, SignOut.layer]),
    Layer.provide(Secrets.layer),
    Layer.provideMerge(Shelf.layer),
    Layer.provideMerge(Product.layer),
  )

const entry = (dn: string, values: Readonly<Record<string, ReadonlyArray<string>>>): Entry => ({
  dn,
  values: Object.fromEntries(
    Object.entries(values).map(([name, each]) => [
      name.toLowerCase(),
      each.map((value) => new TextEncoder().encode(value)),
    ]),
  ),
})

const person = (uid: string, changes: Readonly<Record<string, ReadonlyArray<string>>> = {}) =>
  entry(`uid=${uid}, dc=example`, {
    entryUUID: [`id-${uid}`],
    uid: [uid],
    mail: [`${uid}@corp.example`],
    givenName: ["Given"],
    sn: ["Family"],
    ...changes,
  })

const group = (cn: string, ...member: ReadonlyArray<string>) =>
  entry(`cn=${cn},dc=example`, { entryUUID: [`id-${cn}`], cn: [cn], member })

const fill = (people: ReadonlyArray<Entry>, groups: ReadonlyArray<Entry> = []) =>
  Effect.flatMap(Shelf, (shelf) => Ref.set(shelf, Option.some({ people, groups })))

const run = Effect.flatMap(DirectorySync, (sync) => sync.run)

const named = Effect.fnUntraced(function* (username: string) {
  const users = yield* Users
  const found = yield* users.named(Username.make(username))

  return Option.getOrThrow(found)
})

const groupNames = Effect.fnUntraced(function* (username: string) {
  const groups = yield* Groups
  const user = yield* named(username)
  const own = yield* groups.among(user.groups)

  return own.map(({ name }) => name).toSorted()
})

const tags = ({ steps }: Pick<Plan, "steps">) => steps.map(({ _tag }) => _tag)

layer(syncing())("a directory sync", (test) => {
  test.effect("adds people and groups, and the next one changes nothing", () =>
    Effect.gen(function* () {
      yield* fill(
        [person("ada"), person("bob", { mail: ["not an address"] })],
        [group("crew", "UID=ada,DC=Example", "bob"), group("admins", "uid=ada,dc=example")],
      )
      const first = yield* run
      const second = yield* run
      const ada = yield* named("ada")
      const bob = yield* named("bob")

      assert.deepStrictEqual(tags(first), ["AddGroup", "AddGroup", "AddPerson", "AddPerson"])
      assert.deepStrictEqual(second.steps, [])
      assert.deepStrictEqual(
        [ada.firstName, ada.lastName, ada.email, ada.emailVerified, ada.admin],
        ["Given", "Family", "ada@corp.example", true, true],
      )
      assert.deepStrictEqual([bob.email, bob.emailVerified, bob.admin], [undefined, false, false])
      assert.deepStrictEqual(yield* groupNames("ada"), ["admins", "crew"])
      assert.deepStrictEqual(yield* groupNames("bob"), ["crew"])
    }),
  )

  test.effect("adds each group and person once, even when two start together", () =>
    Effect.gen(function* () {
      const groups = yield* Groups
      const users = yield* Users
      yield* fill([person("solo")], [group("solos", "solo")])
      const runs = yield* Effect.all([run, run], { concurrency: "unbounded" })
      const allGroups = yield* groups.list
      const everyone = yield* users.list

      assert.strictEqual(allGroups.filter(({ name }) => name === "solos").length, 1)
      assert.strictEqual(everyone.filter(({ username }) => username === "solo").length, 1)
      assert.isTrue(runs.some(({ steps }) => steps.length === 0))
    }),
  )

  test.effect("shows what it would do without doing it", () =>
    Effect.gen(function* () {
      const sync = yield* DirectorySync
      const users = yield* Users
      yield* fill([person("ada"), person("bob"), person("newcomer")])
      const before = yield* users.list
      const plan = yield* sync.preview
      const after = yield* users.list

      assert.include(tags(plan), "AddPerson")
      assert.deepStrictEqual(after, before)
    }),
  )

  test.effect("follows renames, and leaves local groups and claims alone", () =>
    Effect.gen(function* () {
      const groups = yield* Groups
      const users = yield* Users
      yield* fill([person("ren")], [group("team", "ren")])
      yield* run
      const local = yield* groups.create(GroupName.make("local-only"), {})
      const ren = yield* named("ren")
      yield* users.update(ren.id, {
        ...ren,
        groups: [...ren.groups, local.id],
        claims: { kept: true },
      })
      yield* fill(
        [person("renata", { entryUUID: ["id-ren"] })],
        [
          entry("cn=squad,dc=example", {
            entryUUID: ["id-team"],
            cn: ["squad"],
            member: ["renata"],
          }),
        ],
      )
      const plan = yield* run
      const renata = yield* named("renata")

      assert.include(tags(plan), "RenameGroup")
      assert.strictEqual(renata.id, ren.id)
      assert.deepStrictEqual(renata.claims, { kept: true })
      assert.deepStrictEqual(yield* groupNames("renata"), ["local-only", "squad"])
    }),
  )

  test.effect("takes a membership away when the directory does", () =>
    Effect.gen(function* () {
      yield* fill([person("mem")], [group("members", "mem")])
      yield* run
      yield* fill([person("mem")], [group("members")])
      yield* run

      assert.deepStrictEqual(yield* groupNames("mem"), [])
    }),
  )

  test.effect("disables whoever is gone, signs them out, and lets them back", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const audit = yield* AuditLog
      yield* fill([person("gone"), person("stays")])
      yield* run
      const before = yield* named("gone")
      const at = yield* DateTime.now
      yield* sessions.start({ account: before.id, at })
      yield* fill([person("stays")])
      const away = yield* run
      const disabled = yield* named("gone")
      const open = yield* sessions.ofAccount(before.id)
      const again = yield* run
      yield* fill([person("gone"), person("stays")])
      yield* run
      const back = yield* named("gone")
      const events = yield* audit.ofAccount(before.id)

      assert.include(tags(away), "DisablePerson")
      assert.isTrue(disabled.disabled)
      assert.deepStrictEqual(open, [])
      assert.notInclude(tags(again), "DisablePerson")
      assert.strictEqual(back.id, before.id)
      assert.isFalse(back.disabled)
      assert.isTrue(events.every(({ event }) => AuditEvent.guards.AccountSynced(event)))
    }),
  )

  test.effect("ends what someone had from an app when they leave its group", () =>
    Effect.gen(function* () {
      const clients = yield* Clients
      const grants = yield* Grants
      const groups = yield* Groups
      yield* fill([person("mover"), person("stays")], [group("movers", "mover", "stays")])
      yield* run
      const all = yield* groups.list
      const movers = all.filter(({ name }) => name === "movers").map(({ id }) => id)
      const { view } = yield* clients.create({
        name: "Movers",
        redirectUris: [RedirectUri.make("https://app.example/cb")],
        postLogoutRedirectUris: [],
        isPublic: false,
        pkce: "Required",
        consent: "Implicit",
        access: ClientAccess.cases.Groups.make({ groups: movers }),
      })
      const at = yield* DateTime.now
      const openFor = Effect.fnUntraced(function* (name: string) {
        const { id } = yield* named(name)

        return yield* grants.open({ client: view.id, signIn: { account: id, at }, scopes: [] })
      })
      const left = yield* openFor("mover")
      const kept = yield* openFor("stays")
      yield* fill([person("mover"), person("stays")], [group("movers", "stays")])
      yield* run
      const working = yield* Effect.forEach([left, kept], ({ id }) =>
        Effect.isSuccess(grants.active(id)),
      )

      assert.deepStrictEqual(working, [false, true])
    }),
  )

  test.effect("does not bring back someone an admin disabled", () =>
    Effect.gen(function* () {
      const users = yield* Users
      yield* fill([person("banned"), person("stays")])
      yield* run
      const banned = yield* named("banned")
      yield* users.update(banned.id, { ...banned, disabled: true })
      yield* fill([person("stays")])
      yield* run
      yield* fill([person("banned"), person("stays")])
      yield* run

      assert.isTrue((yield* named("banned")).disabled)
    }),
  )

  test.effect("never takes over a local account by its name or email", () =>
    Effect.gen(function* () {
      const users = yield* Users
      const groups = yield* Groups
      const local = yield* users.create(profile("local-ada"))
      yield* groups.create(GroupName.make("local-crew"), {})
      yield* fill(
        [
          person("local-ada", { mail: [] }),
          person("other", { mail: ["LOCAL-ADA@example.com"] }),
          person("stays"),
        ],
        [group("local-crew", "stays")],
      )
      const plan = yield* run
      const after = yield* named("local-ada")

      assert.deepStrictEqual(after, local)
      assert.strictEqual(plan.notes.filter((note) => note.includes("is left alone")).length, 3)
      assert.notInclude(yield* groupNames("stays"), GroupName.make("local-crew"))
    }),
  )

  test.effect("leaves out what it cannot read, and says so", () =>
    Effect.gen(function* () {
      yield* fill(
        [
          person("stays"),
          person("Not Valid!"),
          person("noid", { entryUUID: [] }),
          entry("uid=bare,dc=example", {}),
        ],
        [group("-bad-"), group("good")],
      )
      const plan = yield* run

      assert.strictEqual(plan.notes.filter((note) => note.includes("is left out")).length, 4)
    }),
  )

  test.effect("changes nothing when the directory is empty or down", () =>
    Effect.gen(function* () {
      const shelf = yield* Shelf
      const users = yield* Users
      yield* fill([person("stays")])
      yield* run
      const before = yield* users.list
      yield* fill([])
      const empty = yield* Effect.flip(run)
      yield* Ref.set(shelf, Option.none())
      const down = yield* Effect.flip(run)

      assert.include(empty.message, "nobody in it")
      assert.include(down.message, "could not be used")
      assert.deepStrictEqual(yield* users.list, before)
    }),
  )
})

layer(syncing())("a sync of the only admins", (test) => {
  test.effect("keeps somebody in charge", () =>
    Effect.gen(function* () {
      const users = yield* Users
      yield* fill([person("boss"), person("worker")], [group("admins", "boss")])
      yield* run
      const bootstrap = yield* named("admin")
      yield* users.remove(bootstrap.id)
      yield* fill([person("worker")], [group("admins")])
      const gone = yield* run
      yield* fill([person("boss"), person("worker")], [group("admins")])
      const demoted = yield* run
      const boss = yield* named("boss")

      assert.deepStrictEqual([boss.admin, boss.disabled], [true, false])
      assert.isTrue(gone.notes.some((note) => note.includes("nobody in charge")))
      assert.isTrue(demoted.notes.some((note) => note.includes("nobody in charge")))
    }),
  )
})

layer(syncing({ adminGroup: Option.none(), emailsVerified: false }))(
  "a sync that says nothing of admins or verified addresses",
  (test) => {
    test.effect("leaves both as an admin set them", () =>
      Effect.gen(function* () {
        const users = yield* Users
        yield* fill([person("ada")])
        yield* run
        const ada = yield* named("ada")
        yield* users.update(ada.id, { ...ada, admin: true, emailVerified: true })
        yield* fill([person("ada", { givenName: ["Augusta"] })])
        yield* run
        const same = yield* named("ada")
        yield* fill([person("ada", { mail: ["new@corp.example"] })])
        yield* run
        const moved = yield* named("ada")

        assert.isFalse(ada.emailVerified)
        assert.deepStrictEqual(
          [same.firstName, same.admin, same.emailVerified],
          ["Augusta", true, true],
        )
        assert.deepStrictEqual([moved.email, moved.emailVerified], ["new@corp.example", false])
      }),
    )
  },
)

layer(DirectorySync.layerOff)("without a directory", (test) => {
  test.effect("there is nothing to sync, and it says so", () =>
    Effect.gen(function* () {
      const sync = yield* DirectorySync
      const refused = yield* Effect.flip(sync.run)

      assert.isFalse(sync.isOn)
      assert.include(refused.message, "no directory is set up")
    }),
  )
})

const note = (text: string) => ({ steps: [], notes: [text] })

describe("what a sync decides", () => {
  it("adds up the same in any grouping, from nothing", () => {
    const [a, b, c] = [note("a"), note("b"), note("c")]

    assert.deepStrictEqual(combine(combine(a, b), c), combine(a, combine(b, c)))
    assert.deepStrictEqual(combine({ steps: [], notes: [] }, a), a)
    assert.deepStrictEqual(combine(a, { steps: [], notes: [] }), a)
  })
})

const settingsFrom = Effect.fnUntraced(function* (
  values: Readonly<Record<string, string>>,
  password = "p4ss",
) {
  const files = yield* FileSystem.FileSystem
  const directory = yield* files.makeTempDirectoryScoped()
  const path = `${directory}/password`
  yield* files.writeFileString(path, `${password}\n`)

  return yield* Effect.provide(
    readDirectorySettings,
    ConfigProvider.layer(ConfigProvider.fromUnknown({ OIDC_LDAP_PASSWORD_FILE: path, ...values })),
  )
})

const base = {
  OIDC_LDAP_HOST: "ldap.example",
  OIDC_LDAP_BIND_DN: "cn=sync",
  OIDC_LDAP_BASE: "dc=example",
}

layer(BunServices.layer)("directory settings", (test) => {
  test.effect.each([
    [{}, "starttls", "StartTls", 389],
    [{ OIDC_LDAP_SECURITY: "implicit" }, "implicit", "Implicit", 636],
    [{ OIDC_LDAP_SECURITY: "none", OIDC_LDAP_PORT: "1389" }, "none", "Plain", 1389],
  ] as const)(
    "%o connect with %s",
    Effect.fnUntraced(function* ([changes, , security, port]) {
      const read = Option.getOrThrow(yield* settingsFrom({ ...base, ...changes }))

      assert.strictEqual(read.security._tag, security)
      assert.strictEqual(read.port, port)
    }),
  )

  test.effect("are none without a host, and never take an empty password or a broken filter", () =>
    Effect.gen(function* () {
      const none = yield* settingsFrom({})
      const empty = yield* Effect.flip(settingsFrom(base, ""))
      const filter = yield* Effect.flip(settingsFrom({ ...base, OIDC_LDAP_PEOPLE: "(broken" }))

      assert.isTrue(Option.isNone(none))
      assert.strictEqual(empty._tag, "SettingsInvalid")
      assert.strictEqual(filter._tag, "ConfigError")
    }),
  )
})

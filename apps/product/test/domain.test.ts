import { Endings } from "@effect-oidc/provider/account/Endings"
import { AccountProvider } from "@effect-oidc/provider/account/AccountProvider"
import { Authentication, Client } from "@effect-oidc/provider/client/Client"
import { AccountId, ClientId } from "@effect-oidc/provider/identifier/Ids"
import { assert, describe, it, layer } from "@effect/vitest"
import { Duration, Effect, Option, Schema } from "effect"
import { TestClock } from "effect/testing"
import { mayUse } from "../src/access/ClientAccess.ts"
import { Settings } from "../src/app/Settings.ts"
import { AuditEvent, AuditLog, fromInside } from "../src/audit/AuditLog.ts"
import { GroupName, Groups } from "../src/groups/Groups.ts"
import { LinkToken, OneTimeLinks } from "../src/links/OneTimeLinks.ts"
import { Email, GroupId, Username, displayName } from "../src/users/User.ts"
import { Users } from "../src/users/Users.ts"
import * as Domain from "./Domain.ts"
import * as Product from "./Product.ts"

const { profile, whileDown } = Domain

const tagOf = <A, E extends { readonly _tag: string }, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.map(Effect.flip(effect), (error) => error._tag)

const settingsWith = (changes: Readonly<Record<string, string>>) =>
  Effect.provide(Settings, Product.configured(changes))

layer(Domain.layer)("the product's records", (test) => {
  describe("users", () => {
    test.effect("are found by id, username and email in any case", () =>
      Effect.gen(function* () {
        const users = yield* Users
        const user = yield* users.create(profile("ada"))
        const found = yield* Effect.all([
          users.find(user.id),
          users.named(Username.make("ada")),
          users.withEmail(Email.make("ADA@example.com")),
        ])
        const missing = yield* users.named(Username.make("nobody"))
        const everyone = yield* users.list

        found.map((each) => assert.deepStrictEqual(each, Option.some(user)))
        assert.isTrue(Option.isNone(missing))
        assert.include(
          everyone.map(({ id }) => id),
          user.id,
        )
      }),
    )

    test.effect("keep their names to themselves, and a refused user takes none", () =>
      Effect.gen(function* () {
        const users = yield* Users
        yield* users.create(profile("bea"))
        const byName = yield* Effect.flip(
          users.create(profile("bea", { email: Email.make("other@example.com") })),
        )
        const byEmail = yield* Effect.flip(
          users.create(profile("bee", { email: Email.make("bea@example.com") })),
        )
        const retried = yield* users.create(profile("bee"))

        assert.strictEqual(byName._tag, "NameTaken")
        assert.include(byName, { field: "username" })
        assert.strictEqual(byEmail._tag, "NameTaken")
        assert.include(byEmail, { field: "email" })
        assert.include(byEmail.message, "email")
        assert.strictEqual(retried.username, "bee")
      }),
    )

    test.effect("release a name they change, and keep it when the change is refused", () =>
      Effect.gen(function* () {
        const users = yield* Users
        const cleo = yield* users.create(profile("cleo"))
        yield* users.create(profile("dora"))
        const refused = yield* tagOf(users.update(cleo.id, profile("dora")))
        const still = yield* users.named(Username.make("cleo"))
        const { email: _, ...withoutEmail } = profile("cleopatra")
        const renamed = yield* users.update(cleo.id, withoutEmail)
        const old = yield* users.named(Username.make("cleo"))
        const oldEmail = yield* users.withEmail(Email.make("cleo@example.com"))

        assert.strictEqual(refused, "NameTaken")
        assert.isTrue(Option.isSome(still))
        assert.strictEqual(renamed.username, "cleopatra")
        assert.isUndefined(renamed.email)
        assert.isTrue(Option.isNone(old) && Option.isNone(oldEmail))
      }),
    )

    test.effect("are removed with their names", () =>
      Effect.gen(function* () {
        const users = yield* Users
        const eve = yield* users.create(profile("eve"))
        yield* users.remove(eve.id)
        yield* users.remove(eve.id)
        const gone = yield* users.find(eve.id)
        const changed = yield* tagOf(users.update(eve.id, profile("eve")))
        const again = yield* users.create(profile("eve"), AccountId.make("kept-id"))

        assert.isTrue(Option.isNone(gone))
        assert.strictEqual(changed, "NoSuchUser")
        assert.strictEqual(again.id, "kept-id")
      }),
    )
  })

  describe("groups", () => {
    test.effect("have one name each", () =>
      Effect.gen(function* () {
        const groups = yield* Groups
        const admins = yield* groups.create(GroupName.make("Admins"), {})
        const staff = yield* groups.create(GroupName.make("Staff"), {})
        const taken = yield* tagOf(groups.create(admins.name, {}))
        const renamed = yield* tagOf(groups.update({ ...staff, name: admins.name }))
        yield* groups.update({ ...staff, name: GroupName.make("Crew") })
        const among = yield* groups.among([
          staff.id,
          GroupId.make("01a22baa-1952-74b8-b6da-b73d7bbfada1"),
        ])
        yield* groups.remove(admins.id)
        const left = yield* groups.list

        assert.deepStrictEqual([taken, renamed], ["GroupNameTaken", "GroupNameTaken"])
        assert.deepStrictEqual(
          among.map(({ name }) => name),
          ["Crew"],
        )
        assert.deepStrictEqual(
          left.map(({ name }) => name),
          ["Crew"],
        )
      }),
    )
  })

  describe("claims", () => {
    test.effect("come from the person, then their own claims, then their groups'", () =>
      Effect.gen(function* () {
        const users = yield* Users
        const groups = yield* Groups
        const accounts = yield* AccountProvider
        const group = yield* groups.create(GroupName.make("Engines"), {
          quota: 1,
          name: "never",
          team: "engines",
        })
        const user = yield* users.create(
          profile("fay", { groups: [group.id], claims: { quota: 2, email: "never" } }),
        )
        const account = yield* accounts.find(user.id)

        assert.deepInclude(Option.getOrThrow(account).claims, {
          quota: 2,
          team: "engines",
          name: "Ada Lovelace",
          email: "fay@example.com",
          preferred_username: "fay",
          groups: ["Engines"],
        })
      }),
    )

    test.effect("leave out an email nobody gave", () =>
      Effect.gen(function* () {
        const users = yield* Users
        const accounts = yield* AccountProvider
        const { email: _, ...withoutEmail } = profile("gia")
        const user = yield* users.create(withoutEmail)
        const account = yield* accounts.find(user.id)

        assert.notProperty(Option.getOrThrow(account).claims, "email")
      }),
    )

    test.effect("of someone disabled or gone are nothing", () =>
      Effect.gen(function* () {
        const users = yield* Users
        const accounts = yield* AccountProvider
        const user = yield* users.create(profile("hal", { disabled: true }))
        const disabled = yield* accounts.find(user.id)
        const gone = yield* accounts.find(AccountId.make("nobody"))

        assert.isTrue(Option.isNone(disabled) && Option.isNone(gone))
      }),
    )
  })

  describe("the proxies in front", () => {
    test.effect("are counted, and none unless told", () =>
      Effect.gen(function* () {
        const none = yield* settingsWith({})
        const two = yield* settingsWith({ OIDC_TRUSTED_PROXIES: "2" })
        const both = yield* settingsWith({ OIDC_TRUST_PROXY: "true", OIDC_TRUSTED_PROXIES: "1" })

        assert.deepStrictEqual(
          [none, two, both].map(({ trustedProxies }) => trustedProxies),
          [0, 2, 1],
        )
      }),
    )

    test.effect("and a key that is not a random one stops it from starting", () =>
      Effect.gen(function* () {
        const error = yield* Effect.flip(
          settingsWith({ OIDC_WRAPPING_KEY_FILE: import.meta.filename }),
        )

        assert.include(error.message, "wrapping-key command")
      }),
    )

    test.effect("that are trusted but not counted stop it from starting", () =>
      Effect.gen(function* () {
        const uncounted = yield* Effect.flip(settingsWith({ OIDC_TRUST_PROXY: "true" }))
        const negative = yield* Effect.flip(settingsWith({ OIDC_TRUSTED_PROXIES: "-1" }))

        assert.include(uncounted.message, "OIDC_TRUSTED_PROXIES")
        assert.include(negative.message, "OIDC_TRUSTED_PROXIES")
      }),
    )
  })

  describe("one-time links", () => {
    const account = AccountId.make("someone")

    test.effect("do not outlive an ending of everything", () =>
      Effect.gen(function* () {
        const links = yield* OneTimeLinks
        const endings = yield* Endings
        const ended = AccountId.make("ended")
        const before = yield* links.make(ended, "sign-in", Duration.hours(1))
        yield* endings.endAccount(ended)
        const after = yield* links.make(ended, "sign-in", Duration.hours(1))
        const gone = yield* tagOf(links.use(before))
        const used = yield* links.use(after)

        assert.strictEqual(gone, "LinkGone")
        assert.include(used, { account: ended, asOf: 1 })
      }),
    )

    test.effect("work once and within their time", () =>
      Effect.gen(function* () {
        const links = yield* OneTimeLinks
        const token = yield* links.make(account, "invite", Duration.hours(1))
        const late = yield* links.make(account, "invite", Duration.hours(1))
        const used = yield* links.use(token)
        const again = yield* Effect.flip(links.use(token))
        yield* TestClock.adjust("1 hour")
        const expired = yield* tagOf(links.use(late))
        const unknown = yield* tagOf(links.use(LinkToken.make("a".repeat(43))))

        assert.include(used, { account, purpose: "invite" })
        assert.strictEqual(again._tag, "LinkGone")
        assert.deepStrictEqual([expired, unknown], ["LinkGone", "LinkGone"])
      }),
    )
  })

  describe("the audit log", () => {
    test.effect("is newest first, whole or for one person, and kept a year", () =>
      Effect.gen(function* () {
        const audit = yield* AuditLog
        const ada = AccountId.make("ada-id")
        yield* audit.append(AuditEvent.cases.SignedIn.make({ method: "passkey" }), ada, fromInside)
        yield* audit.append(AuditEvent.cases.SignInFailed.make({ reason: "passkey" }), undefined, {
          address: "203.0.113.5",
          agent: "Firefox",
        })
        const all = yield* audit.all
        const own = yield* audit.ofAccount(ada)

        assert.deepStrictEqual(
          all.map(({ event }) => event._tag),
          ["SignInFailed", "SignedIn"],
        )
        assert.include(all[0], { address: "203.0.113.5", agent: "Firefox" })
        assert.deepStrictEqual(
          own.map(({ event }) => event._tag),
          ["SignedIn"],
        )
      }),
    )
  })

  test.effect("say so when the store is down", () =>
    Effect.gen(function* () {
      const users = yield* Users
      const groups = yield* Groups
      const links = yield* OneTimeLinks
      const audit = yield* AuditLog
      const accounts = yield* AccountProvider
      const id = AccountId.make("x")
      const tags = yield* Effect.all([
        tagOf(whileDown(users.create(profile("zed")))),
        tagOf(whileDown(users.update(id, profile("zed")))),
        tagOf(whileDown(groups.list)),
        tagOf(whileDown(links.make(id, "setup", Duration.hours(1)))),
        tagOf(whileDown(links.use(LinkToken.make("a".repeat(43))))),
        tagOf(whileDown(audit.all)),
        tagOf(
          whileDown(audit.append(AuditEvent.cases.SignedOutEverywhere.make({}), id, fromInside)),
        ),
        tagOf(whileDown(accounts.find(id))),
      ])

      assert.deepStrictEqual(tags, [
        "UsersUnavailable",
        "UsersUnavailable",
        "GroupsUnavailable",
        "LinksUnavailable",
        "LinksUnavailable",
        "AuditUnavailable",
        "AuditUnavailable",
        "AccountProviderError",
      ])
    }),
  )
})

const clientWith = (metadata: Schema.JsonObject) =>
  Client.make({
    id: ClientId.make("app"),
    name: "App",
    application: "Native",
    authentication: Authentication.cases.Public.make({}),
    redirectUris: [],
    grantTypes: [],
    responseTypes: [],
    scopes: [],
    consent: "Implicit",
    pkce: "Required",
    idTokenAlgorithm: "ES256",
    metadata,
  })

describe("who may use an app", () => {
  const group = GroupId.make("01a22baa-1952-74b8-b6da-b73d7bbfada1")

  it.each([
    ["anyone, when no groups are named", {}, [], true],
    ["nobody, when the list is empty", { allowed_groups: [] }, [group], false],
    ["a member", { allowed_groups: [group] }, [group], true],
    ["not someone else", { allowed_groups: [group] }, [], false],
    ["nobody, when the list cannot be read", { allowed_groups: "admins" }, [group], false],
  ] as const)("%s", (_, metadata, groups, allowed) => {
    assert.strictEqual(mayUse(clientWith(metadata), profile("ada", { groups })), allowed)
  })
})

describe("names", () => {
  it.each([
    [Username, "ada", true],
    [Username, "ada.l@x", true],
    [Username, "Ada", false],
    [Username, "-ada", false],
    [Username, "", false],
    [Email, "a@b", true],
    [Email, "a b@c", false],
    [GroupName, "The crew", true],
    [GroupName, " crew", false],
  ] as const)("%s %s is %s", (schema, value, valid) => {
    assert.strictEqual(Schema.is(schema)(value), valid)
  })

  it("a person without a name is shown by username", () => {
    assert.strictEqual(displayName(profile("ada", { firstName: "", lastName: "" })), "ada")
  })
})

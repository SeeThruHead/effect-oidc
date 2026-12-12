import { Scope } from "@effect-oidc/provider/identifier/Ids"
import { ResourceId } from "@effect-oidc/provider/resource-indicators/Resources"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import * as Forms from "../src/admin/Forms.ts"
import { ClientAccess, ClientSettings } from "../src/clients/Clients.ts"
import { ApiDetails } from "../src/apis/Apis.ts"
import { GroupName } from "../src/groups/Groups.ts"
import type { Refused } from "../src/api/Contract.ts"
import { GroupId } from "../src/users/User.ts"
import { profile } from "./Domain.ts"

const group = GroupId.make("01a22baa-1952-74b8-b6da-b73d7bbfada1")

const decodeSettings = Schema.decodeUnknownSync(ClientSettings)

const settings = decodeSettings({
  name: "Sprocket",
  redirectUris: ["https://app.example/cb", "https://app.example/other"],
  postLogoutRedirectUris: ["https://app.example/out"],
  backchannelLogoutUri: "https://app.example/back",
  frontchannelLogoutUri: "https://app.example/front",
  launchUri: "https://app.example/",
  logoUri: "https://app.example/logo.png",
  isPublic: false,
  pkce: "Optional",
  consent: "Implicit",
  devices: true,
  pushed: true,
  freshSignIn: true,
  secondFactor: true,
  machine: true,
  readableTokens: true,
  apiScopes: ["notes:read", "notes:write"],
  darkLogoUri: "https://app.example/dark.png",
  accessMinutes: 5,
  refreshDays: 2,
  federated: [
    { issuer: "https://platform.example", subject: "job", jwks_uri: "https://platform.example/k" },
  ],
  access: ClientAccess.cases.Groups.make({ groups: [group] }),
})

const bare = decodeSettings({
  name: "Bare",
  redirectUris: ["com.example.app:/cb"],
  postLogoutRedirectUris: [],
  isPublic: true,
  pkce: "Required",
  consent: "Required",
  access: ClientAccess.cases.Everyone.make({}),
})

const without = (fields: Forms.Fields, name: string): Forms.Fields =>
  fields.filter(([key]) => key !== name)

const replaced = (fields: Forms.Fields, name: string, value: string): Forms.Fields => [
  ...without(fields, name),
  [name, value],
]

describe("a form", () => {
  it.effect.each([
    profile("ada", { admin: true, groups: [group], claims: { team: "engines", n: [1, {}] } }),
    profile("bob", { emailVerified: false, disabled: true, claims: {} }),
  ])(
    "gives back the person it was filled with",
    Effect.fnUntraced(function* (person) {
      const read = yield* Forms.profileFrom(Forms.profileFields(person))

      assert.deepStrictEqual(read, person)
    }),
  )

  it.effect.each([settings, bare])(
    "gives back the app it was filled with",
    Effect.fnUntraced(function* (app) {
      assert.deepStrictEqual(yield* Forms.settingsFrom(Forms.settingsFields(app)), app)
    }),
  )

  it.effect("gives back the group it was filled with", () =>
    Effect.gen(function* () {
      const crew = { name: GroupName.make("crew"), claims: { a: true } }

      assert.deepStrictEqual(yield* Forms.groupFrom(Forms.groupFields(crew)), crew)
    }),
  )

  it.effect("gives back the API it was filled with, each scope once", () =>
    Effect.gen(function* () {
      const notes = ApiDetails.make({
        name: "Notes",
        identifier: ResourceId.make("https://notes.example"),
        scopes: [Scope.make("notes:read"), Scope.make("notes:write")],
      })
      const fields = Forms.apiFields(notes)
      const twice = replaced(fields, "scopes", "notes:read notes:write\nnotes:read")

      assert.deepStrictEqual(yield* Forms.apiFrom(fields), notes)
      assert.deepStrictEqual(yield* Forms.apiFrom(twice), notes)
    }),
  )

  it.effect("takes empty claims and an empty email as none", () =>
    Effect.gen(function* () {
      const fields = Forms.profileFields(profile("ada"))
      const read = yield* Forms.profileFrom(
        replaced(replaced(fields, "claims", "  "), "email", " "),
      )

      assert.deepStrictEqual(read.claims, {})
      assert.notProperty(read, "email")
    }),
  )

  it.effect.each([
    [
      "a bad username",
      Forms.profileFrom(replaced(Forms.profileFields(profile("ada")), "username", "A b")),
    ],
    [
      "claims that are not an object",
      Forms.profileFrom(replaced(Forms.profileFields(profile("ada")), "claims", "[]")),
    ],
    ["a group without a name", Forms.groupFrom([])],
    [
      "an API without scopes",
      Forms.apiFrom([
        ["name", "a"],
        ["identifier", "urn:a"],
      ]),
    ],
    [
      "an API that is no URI",
      Forms.apiFrom([
        ["name", "a"],
        ["identifier", "a"],
        ["scopes", "a"],
      ]),
    ],
    [
      "no callback address",
      Forms.settingsFrom(without(Forms.settingsFields(settings), "redirectUris")),
    ],
    [
      "an insecure callback",
      Forms.settingsFrom(
        replaced(Forms.settingsFields(settings), "redirectUris", "http://app.example/cb"),
      ),
    ],
    [
      "nobody chosen to use it",
      Forms.settingsFrom(without(Forms.settingsFields(settings), "access")),
    ],
  ] as const)(
    "refuses %s",
    Effect.fnUntraced(function* ([, reading]: readonly [string, Effect.Effect<object, Refused>]) {
      const isRead = yield* Effect.isSuccess(reading)

      assert.isFalse(isRead)
    }),
  )
})

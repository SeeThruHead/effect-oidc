import { BunCrypto } from "@effect/platform-bun"
import { assert, expectTypeOf, it as unit, layer } from "@effect/vitest"
import { Effect, Layer, Redacted, type Schema } from "effect"
import { Subjects } from "../account/Subjects.ts"
import { ClientDocuments } from "../client-documents/ClientDocuments.ts"
import { RegistrationChecks, Registrations } from "../client-registration/Registrations.ts"
import { Features } from "../feature/Features.ts"
import { AccountId, ClientId } from "../identifier/Ids.ts"
import { RedirectUri } from "../identifier/Uris.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Installed from "../testing/Installed.ts"
import * as Receiver from "../testing/Receiver.ts"
import { ada, clientWith } from "../testing/Samples.ts"
import * as PairwiseSubjects from "./PairwiseSubjects.ts"

const salted = (salt: string) =>
  PairwiseSubjects.layer({ salt: Redacted.make(salt) }).pipe(
    Layer.provide(Secrets.layer),
    Layer.provide(BunCrypto.layer),
  )

const at = (uri: string, metadata: Schema.JsonObject = {}) =>
  clientWith({
    redirectUris: [RedirectUri.make(uri)],
    metadata: Object.fromEntries([["subject_type", "pairwise"], ...Object.entries(metadata)]),
  })

const subjectOf = (client: ReturnType<typeof at>, account = ada.id) =>
  Effect.flatMap(Subjects, (subjects) => subjects.of(client, account))

layer(salted("pepper"))("a pairwise subject", (it) => {
  it.effect("is the same for one person at one site, and another for any other", () =>
    Effect.gen(function* () {
      const one = yield* subjectOf(at("https://app.example/cb"))
      const same = yield* subjectOf(at("https://app.example/other"))
      const site = yield* subjectOf(at("https://other.example/cb"))
      const person = yield* subjectOf(at("https://app.example/cb"), AccountId.make("bob"))
      const salt = yield* subjectOf(at("https://app.example/cb")).pipe(
        Effect.provide(salted("salt")),
      )

      assert.strictEqual(one, same)
      assert.strictEqual(new Set([one, site, person, salt]).size, 4)
      assert.match(one, /^[A-Za-z0-9_-]{43}$/)
    }),
  )

  it.effect("is of the sector, or else the first address, or else the app", () =>
    Effect.gen(function* () {
      const sector = { sector_identifier_uri: "https://sector.example/uris" }
      const one = yield* subjectOf(at("https://a.example/cb", sector))
      const two = yield* subjectOf(at("https://b.example/cb", sector))
      const bare = { ...at("https://a.example/cb"), redirectUris: [] }
      const nowhere = yield* subjectOf(bare)
      const other = yield* subjectOf({ ...bare, id: ClientId.make("other") })

      assert.strictEqual(one, two)
      assert.notStrictEqual(nowhere, other)
    }),
  )

  it.effect("is the account where the app does not ask for one", () =>
    Effect.gen(function* () {
      const subjects = yield* Subjects
      const plain = yield* subjectOf(clientWith())
      const odd = yield* subjectOf(clientWith({ metadata: { subject_type: "odd" } }))

      assert.deepStrictEqual([plain, odd].map(String), ["ada", "ada"])
      assert.deepStrictEqual(subjects.types, ["public", "pairwise"])
    }),
  )
})

const Checking = PairwiseSubjects.PairwiseRegistration.layer.pipe(
  Layer.provide([ClientDocuments.layer, Layer.mock(Registrations, {})]),
  Layer.provideMerge(Receiver.layer),
  Layer.provideMerge(Features.layer),
)

const SECTOR = "https://sector.example/uris"

const checked = Effect.fnUntraced(function* (
  given: Schema.JsonObject,
  uris: ReadonlyArray<string> = ["https://a.example/1", "https://a.example/2"],
) {
  const check = yield* Installed.entry(RegistrationChecks, "pairwise")

  return yield* Effect.isSuccess(
    check({ given, known: {}, redirectUris: uris.map((uri) => RedirectUri.make(uri)) }),
  )
})

layer(Checking)("an app that registers itself", (it) => {
  const two = ["https://a.example/1", "https://b.example/2"]

  it.effect("needs a sector when its addresses are on several hosts", () =>
    Effect.gen(function* () {
      const answers = yield* Effect.all([
        checked({}),
        checked({}, two),
        checked({ subject_type: "pairwise" }),
        checked({ subject_type: "pairwise" }, two),
        checked({ subject_type: "odd" }),
        checked({ sector_identifier_uri: "http://sector.example" }),
      ])

      assert.deepStrictEqual(answers, [true, true, true, false, false, false])
    }),
  )

  it.effect("must be listed there with every address it has", () =>
    Effect.gen(function* () {
      const given = { subject_type: "pairwise", sector_identifier_uri: SECTOR }
      const missing = yield* checked(given, two)
      yield* Receiver.publish(SECTOR, JSON.stringify([...two, "https://c.example"]))
      const listed = yield* checked(given, two)
      yield* Receiver.publish(SECTOR, JSON.stringify(two.slice(1)))
      const unlisted = yield* checked(given, two)
      yield* Receiver.publish(SECTOR, "{}")
      const nonsense = yield* checked(given, two)

      assert.deepStrictEqual([missing, listed, unlisted, nonsense], [false, true, false, false])
    }),
  )
})

unit("its registration cannot be turned on without registration", () => {
  type Needed = Layer.Services<typeof PairwiseSubjects.PairwiseRegistration.layer>

  expectTypeOf<Extract<Needed, Registrations>>().toEqualTypeOf<Registrations>()
  expectTypeOf<Exclude<Needed, Registrations>>().not.toEqualTypeOf<Needed>()
  expectTypeOf<
    Layer.Success<typeof PairwiseSubjects.PairwiseRegistration.layer>
  >().toEqualTypeOf<PairwiseSubjects.PairwiseRegistration>()
})

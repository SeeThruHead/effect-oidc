import { BunCrypto } from "@effect/platform-bun"
import { assert, expectTypeOf, it as unit, layer } from "@effect/vitest"
import { Effect, Layer, Option, Redacted, Ref, Schema } from "effect"
import { Subjects } from "../account/Subjects.ts"
import { ClientDocuments } from "../client-documents/ClientDocuments.ts"
import { RegistrationChecks, Registrations } from "../client-registration/Registrations.ts"
import { Features } from "../feature/Features.ts"
import { AccountId, ClientId } from "../identifier/Ids.ts"
import { RedirectUri } from "../identifier/Uris.ts"
import { Records } from "../storage/Records.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Table from "../storage/Table.ts"
import * as Failing from "../testing/Failing.ts"
import * as Installed from "../testing/Installed.ts"
import * as Receiver from "../testing/Receiver.ts"
import { ada, clientWith } from "../testing/Samples.ts"
import * as PairwiseSubjects from "./PairwiseSubjects.ts"

const salted = (salt: string) =>
  PairwiseSubjects.layer({ salt: Redacted.make(salt) }).pipe(
    Layer.provideMerge(Secrets.layer),
    Layer.provideMerge(Failing.records),
    Layer.provideMerge(Failing.Faults.layer),
    Layer.provideMerge(BunCrypto.layer),
  )

const at = (uri: string, metadata: Schema.JsonObject = {}) =>
  clientWith({
    id: ClientId.make(`${uri}${JSON.stringify(metadata)}`),
    redirectUris: [RedirectUri.make(uri)],
    metadata: Object.fromEntries([["subject_type", "pairwise"], ...Object.entries(metadata)]),
  })

const subjectOf = (client: ReturnType<typeof at>, account = ada.id) =>
  Effect.flatMap(Subjects, (subjects) => subjects.of(client, account))

layer(salted("pepper"))("a pairwise subject", (it) => {
  it.effect("an app already gave out stays the same after the upgrade, and after it moves", () =>
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const before = yield* secrets.hash(["app.example", ada.id, "pepper"].join(" "))
      const app = { ...at("https://app.example/cb"), id: ClientId.make("moving") }
      const now = yield* subjectOf(app)
      const moved = yield* subjectOf({
        ...app,
        redirectUris: [RedirectUri.make("https://new.example/cb")],
      })

      assert.deepStrictEqual([now, moved], [before, before])
    }),
  )

  it.effect("cannot be made while its sector cannot be kept", () =>
    Effect.gen(function* () {
      const app = { ...at("https://app.example/cb"), id: ClientId.make("unkept") }
      const error = yield* Effect.flip(Failing.during("find pairwise-sectors", subjectOf(app)))

      assert.strictEqual(error._tag, "SubjectsUnavailable")
    }),
  )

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

const Late = Layer.effect(
  Records,
  Effect.gen(function* () {
    const real = yield* Records
    const missed = yield* Ref.make(false)

    return Records.of({
      ...real,
      find: Effect.fnUntraced(function* (address) {
        const isFirst = !(yield* Ref.getAndSet(missed, true))
        if (isFirst) return Option.none()

        return yield* real.find(address)
      }),
    })
  }),
).pipe(Layer.provide(Records.layerMemory))

layer(
  PairwiseSubjects.layer({ salt: Redacted.make("pepper") }).pipe(
    Layer.provideMerge(Late),
    Layer.provideMerge(Secrets.layer),
    Layer.provideMerge(BunCrypto.layer),
  ),
)("a pairwise subject another instance made first", (it) => {
  it.effect("is the one it made", () =>
    Effect.gen(function* () {
      const sectors = yield* Table.make("pairwise-sectors", Schema.Struct({ host: Schema.String }))
      const secrets = yield* Secrets
      const app = { ...at("https://app.example/cb"), id: ClientId.make("raced") }
      yield* sectors.insert(app.id, { host: "first.example" }, {})
      const made = yield* subjectOf(app)

      assert.strictEqual(
        String(made),
        yield* secrets.hash(["first.example", ada.id, "pepper"].join(" ")),
      )
    }),
  )
})

const Checking = PairwiseSubjects.PairwiseRegistration.layer.pipe(
  Layer.provide([ClientDocuments.layer, Layer.mock(Registrations, {})]),
  Layer.provideMerge(Receiver.layer),
  Layer.provideMerge(Features.layer),
  Layer.provideMerge(salted("pepper")),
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

const asUris = (all: ReadonlyArray<string>) => all.map((uri) => RedirectUri.make(uri))

layer(Checking)("an app that registered before", (it) => {
  const changed = Effect.fnUntraced(function* (
    before: Schema.JsonObject,
    given: Schema.JsonObject,
    beforeUris: ReadonlyArray<string>,
    uris: ReadonlyArray<string>,
  ) {
    const check = yield* Installed.entry(RegistrationChecks, "pairwise")
    const app = clientWith({
      id: ClientId.make(JSON.stringify([before, given, beforeUris, uris])),
      redirectUris: asUris(beforeUris),
      metadata: before,
    })
    const named = Effect.flatMap(Subjects, (subjects) => subjects.of(app, ada.id))
    yield* Effect.when(named, Effect.succeed(beforeUris.length > 0))

    return yield* Effect.isSuccess(
      check({
        given,
        known: {},
        redirectUris: asUris(uris),
        before: { client: app.id, given: before, redirectUris: asUris(beforeUris) },
      }),
    )
  })

  it.effect("keeps the sector its people were first given, and its subject type", () =>
    Effect.gen(function* () {
      const pairwise = { subject_type: "pairwise" }
      const sector = { ...pairwise, sector_identifier_uri: "https://a.example/uris" }
      const a = ["https://a.example/1"]
      const b = ["https://b.example/1"]
      yield* Receiver.publish("https://a.example/uris", JSON.stringify([...a, ...b]))
      const answers = yield* Effect.all([
        changed(pairwise, pairwise, a, ["https://a.example/2"]),
        changed({}, {}, a, b),
        changed(pairwise, pairwise, a, b),
        changed(pairwise, sector, a, [...a, ...b]),
        changed({}, pairwise, a, a),
        changed(pairwise, {}, a, a),
      ])

      assert.deepStrictEqual(answers, [true, true, false, true, false, false])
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

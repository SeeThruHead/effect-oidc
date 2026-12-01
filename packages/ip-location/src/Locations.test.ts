import { Locations } from "./Locations.ts"
import { open } from "./Mmdb.ts"
import { assert, describe, it } from "@effect/vitest"
import { Array, Effect, Option, Result, Schema } from "effect"
import { NetAddress } from "effect/net"
import * as MmdbFile from "./testing/MmdbFile.ts"

const { encode, file, head, pointer, text } = MmdbFile

const named = (en: string) => ({ names: { en, de: `${en}!` } })

const toronto = encode({
  city: named("Toronto"),
  subdivisions: [named("Ontario")],
  country: named("Canada"),
})

const lookUp = (bytes: Uint8Array, address: string) =>
  Result.flatMap(open(bytes), ({ find }) => find(NetAddress.ipFromStringUnsafe(address)))

const found = (bytes: Uint8Array, address: string) =>
  Option.getOrUndefined(Result.getOrThrow(lookUp(bytes, address)))

const reasonOf = (bytes: Uint8Array, address = "128.0.0.1") =>
  Option.getOrUndefined(
    Option.map(Result.getFailure(lookUp(bytes, address)), ({ message }) => message),
  )

const oneNode = (data: MmdbFile.Bytes, at = 0) => file({ nodes: [[1, 17 + at]], data })

const valueOf = (data: MmdbFile.Bytes, at = 0) => found(oneNode(data, at), "128.0.0.1")

describe("an MMDB file", () => {
  it.each([24, 28, 32])("is read with records of %i bits", (recordSize) => {
    const padding = Array.makeBy(40, () => 0)
    const bytes = file({
      nodes: [
        [1, 2],
        [2, 2 + 16 + 40],
      ],
      data: [...padding, ...text("low")],
      recordSize,
    })

    assert.strictEqual(found(bytes, "64.0.0.1"), "low")
    assert.isUndefined(found(bytes, "1.2.3.4"))
    assert.isUndefined(found(bytes, "200.1.1.1"))
  })

  it("keeps the high bits of a 28 bit record", () => {
    const bytes = file({ nodes: [[2 ** 24 + 5, 2 ** 25 + 5]], data: [], recordSize: 28 })

    assert.strictEqual(reasonOf(bytes, "1.1.1.1"), "it ends too soon")
    assert.strictEqual(reasonOf(bytes, "200.1.1.1"), "it ends too soon")
  })

  it("reads the high bits of each side from its own half", () => {
    const left = file({ nodes: [[2 ** 24 + 5, 17]], data: text("x"), recordSize: 28 })
    const right = file({ nodes: [[17, 2 ** 24 + 5]], data: text("x"), recordSize: 28 })

    assert.strictEqual(reasonOf(left, "1.1.1.1"), "it ends too soon")
    assert.strictEqual(found(left, "200.1.1.1"), "x")
    assert.strictEqual(found(right, "1.1.1.1"), "x")
    assert.strictEqual(reasonOf(right, "200.1.1.1"), "it ends too soon")
  })

  it("finds IPv4 addresses, mapped ones too, under an IPv6 tree", () => {
    const deep = Array.makeBy(96, (index) => [index === 95 ? 96 : index + 1, 97] as const)
    const bytes = file({
      nodes: [...deep, [97, 97 + 16]],
      data: text("four"),
      metadata: { ip_version: 6 },
    })

    assert.strictEqual(found(bytes, "128.0.0.1"), "four")
    assert.strictEqual(found(bytes, "::ffff:128.0.0.1"), "four")
    assert.isUndefined(found(bytes, "2001:db8::1"))
  })

  it("has no IPv6 address in an IPv4 tree", () => {
    assert.isUndefined(found(oneNode(text("x")), "8000::1"))
  })

  it("holds every kind of value that is used, and skips the rest", () => {
    const double = [...head(3, 8), ...Array.makeBy(8, () => 1)]
    const long = "é".repeat(40)
    const longer = "x".repeat(400)
    const longest = "y".repeat(70_000)
    const data = [
      ...head(11, 6),
      ...double,
      ...encode({ a: true, b: false, n: 70_000 }),
      ...text(long),
      ...text(longer),
      ...text(longest),
      ...encode([]),
    ]

    assert.deepStrictEqual(valueOf(data), [
      null,
      { a: true, b: false, n: 70_000 },
      long,
      longer,
      longest,
      [],
    ])
  })

  it("leaves out a field whose name is not text", () => {
    assert.deepStrictEqual(
      valueOf([...head(7, 2), ...encode(1), ...text("x"), ...text("k"), ...text("v")]),
      {
        k: "v",
      },
    )
  })

  it.each([0, 1000, 3000, 600_000])("follows a pointer to %i", (target) => {
    const filler = globalThis.Array.from({ length: target }, () => 0)
    const data = [...filler, ...text("there"), ...head(11, 2), ...pointer(target), ...text("after")]

    assert.deepStrictEqual(valueOf(data, target + 6), ["there", "after"])
  })

  it.each([
    ["nothing", Uint8Array.from([]), "it is not an MMDB file"],
    ["another kind of file", Uint8Array.from([1, 2, 3]), "it is not an MMDB file"],
    [
      "an unknown version",
      file({ nodes: [[1, 1]], data: [], metadata: { binary_format_major_version: 3 } }),
      "its description cannot be used",
    ],
    [
      "an odd record size",
      file({ nodes: [[1, 1]], data: [], metadata: { record_size: 20 } }),
      "its description cannot be used",
    ],
    ["a record past the end", file({ nodes: [[1, 5000]], data: [] }), "it ends too soon"],
    ["a record before the data", file({ nodes: [[1, 3]], data: [] }), undefined],
    [
      "a tree that is cut short",
      file({ nodes: [[1, 1]], data: [], metadata: { node_count: 9999 } }),
      "it ends too soon",
    ],
    ["a pointer to itself", oneNode(pointer(0)), "it is nested too deeply"],
    ["a list that never ends", oneNode(head(11, 50_000)), "it has too many entries"],
    [
      "lists nested too deeply",
      oneNode(Array.makeBy(200, () => head(11, 1)).flat()),
      "it is nested too deeply",
    ],
  ] as const)("that is %s is refused, not read", (_, bytes, reason) => {
    assert.strictEqual(reasonOf(bytes), reason)
  })

  it.effect.prop(
    "never throws, whatever its bytes are",
    [Schema.Array(Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 255 })))],
    ([data]) =>
      Effect.sync(() => {
        assert.isBoolean(Result.isSuccess(lookUp(oneNode(data), "128.0.0.1")))
        assert.isBoolean(Result.isSuccess(lookUp(Uint8Array.from(data), "128.0.0.1")))
      }),
  )
})

const locate = (address: string) =>
  Effect.map(Locations, ({ find }) => Option.getOrUndefined(find(address))?.text)

describe("locations", () => {
  it.effect("are a city, a region and a country, and say where they come from", () =>
    Effect.gen(function* () {
      const { attribution } = yield* Locations

      assert.strictEqual(yield* locate("128.0.0.1"), "Toronto, Ontario, Canada")
      assert.isUndefined(yield* locate("1.1.1.1"))
      assert.isUndefined(yield* locate("not an address"))
      assert.deepStrictEqual(
        attribution,
        Option.some({ text: "IP Geolocation by DB-IP", url: "https://db-ip.com" }),
      )
    }).pipe(Effect.provide(Locations.layerDbIp(oneNode(toronto)))),
  )

  it.effect.each([
    [encode({ country: named("Canada") }), "Canada"],
    [encode({ subdivisions: [], country: named("Canada") }), "Canada"],
    [encode({}), undefined],
    [encode({ city: 1 }), undefined],
    [pointer(0), undefined],
  ] as const)(
    "are what is known of %j",
    Effect.fnUntraced(function* ([data, text_]) {
      const located = yield* Effect.provide(locate("128.0.0.1"), Locations.layerDbIp(oneNode(data)))

      assert.strictEqual(located, text_)
    }),
  )

  it.effect("come from MaxMind as well, and not from a file of another kind", () =>
    Effect.gen(function* () {
      const geoLite = file({
        nodes: [[1, 17]],
        data: toronto,
        metadata: { database_type: "GeoLite2-City" },
      })
      const located = yield* Effect.provide(locate("128.0.0.1"), Locations.layerMaxMind(geoLite))
      const attribution = yield* Effect.provide(
        Effect.map(Locations, (locations) => locations.attribution),
        Locations.layerMaxMind(geoLite),
      )
      const wrong = yield* Effect.flip(
        Effect.provide(locate("128.0.0.1"), Locations.layerDbIp(geoLite)),
      )

      assert.strictEqual(located, "Toronto, Ontario, Canada")
      assert.include(Option.getOrThrow(attribution).text, "MaxMind")
      assert.include(wrong.message, "GeoLite2-City")
    }),
  )

  it.effect("are none when they are off", () =>
    Effect.gen(function* () {
      const { attribution } = yield* Locations

      assert.isUndefined(yield* locate("128.0.0.1"))
      assert.isTrue(Option.isNone(attribution))
    }).pipe(Effect.provide(Locations.layerOff)),
  )
})

import { assert, describe, layer, it } from "@effect/vitest"
import { DateTime, Effect, Layer, Option } from "effect"
import { ClientId } from "../identifier/Ids.ts"
import * as Table from "../storage/Table.ts"
import * as Failing from "../testing/Failing.ts"
import { clientWith } from "../testing/Samples.ts"
import { Client } from "./Client.ts"
import { ClientRegistry } from "./ClientRegistry.ts"

const web = clientWith()

const stored = clientWith({ id: ClientId.make("stored") })

const keep = Effect.fnUntraced(function* (client: Client) {
  const table = yield* Table.make("clients", Client)
  yield* table.put(client.id, client, { expiresAt: yield* DateTime.now })
})

const found = (id: string) =>
  Effect.flatMap(ClientRegistry, (registry) => registry.find(ClientId.make(id)))

describe("clients that are fixed", () => {
  it.effect("are found by their id, and no other is", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* found("web"), Option.some(web))
      assert.deepStrictEqual(yield* found("stored"), Option.none())
    }).pipe(Effect.provide(ClientRegistry.layerStatic([web]))),
  )
})

const Broken = Failing.records.pipe(Layer.provideMerge(Failing.Faults.layer))

layer(ClientRegistry.layerRecords.pipe(Layer.provideMerge(Broken)))(
  "clients in records",
  (test) => {
    test.effect("are found as they were kept", () =>
      Effect.gen(function* () {
        yield* keep(stored)

        assert.deepStrictEqual(yield* found("stored"), Option.some(stored))
        assert.deepStrictEqual(yield* found("missing"), Option.none())
      }),
    )

    test.effect("cannot be found while the records are down", () =>
      Effect.gen(function* () {
        const error = yield* Effect.flip(Failing.during("find clients", found("stored")))

        assert.strictEqual(error._tag, "ClientRegistryError")
      }),
    )
  },
)

layer(ClientRegistry.layerStaticAndRecords([web]).pipe(Layer.provideMerge(Broken)))(
  "clients of both kinds",
  (test) => {
    test.effect("are found, the fixed ones first", () =>
      Effect.gen(function* () {
        yield* keep(stored)
        yield* keep({ ...web, name: "An impostor" })

        assert.deepStrictEqual(yield* found("web"), Option.some(web))
        assert.deepStrictEqual(yield* found("stored"), Option.some(stored))
        assert.deepStrictEqual(yield* found("missing"), Option.none())
      }),
    )

    test.effect("need records only for those that are not fixed", () =>
      Effect.gen(function* () {
        const fixed = yield* Failing.during("find clients", found("web"))
        const error = yield* Effect.flip(Failing.during("find clients", found("stored")))

        assert.isTrue(Option.isSome(fixed))
        assert.strictEqual(error._tag, "ClientRegistryError")
      }),
    )
  },
)

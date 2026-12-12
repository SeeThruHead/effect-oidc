import { Locations } from "@effect-oidc/ip-location/Locations"
import { BunServices } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { ConfigProvider, DateTime, Effect, FileSystem, Layer, Option } from "effect"
import { readLocationSettings } from "../src/app/LocationSettings.ts"
import { Settings } from "../src/app/Settings.ts"
import { AuditEvent, type AuditEntry } from "../src/audit/AuditLog.ts"
import * as Whereabouts from "../src/audit/Whereabouts.ts"
import * as Product from "./Product.ts"

const entry = (address: string): AuditEntry => ({
  id: address,
  at: DateTime.makeUnsafe(0),
  address,
  agent: "test",
  event: AuditEvent.cases.SignedIn.make({ method: "passkey" }),
})

const entries = ["192.0.2.1", "192.0.2.1", "10.0.0.1"].map(entry)

const shown = Effect.map(Whereabouts.makeWhereabouts, (of) => of(entries))

const Somewhere = Layer.succeed(
  Locations,
  Locations.of({
    attribution: Option.some({ text: "By <Us>", url: "https://us.example" }),
    find: (address) =>
      address.startsWith("192") ? Option.some({ text: "Tiny & Far" }) : Option.none(),
  }),
)

const read = (values: Readonly<Record<string, string>>) =>
  Effect.provide(readLocationSettings, ConfigProvider.layer(ConfigProvider.fromUnknown(values)))

layer(Product.layer.pipe(Layer.provideMerge(BunServices.layer)))("where an address is", (it) => {
  it.effect("stands beside it, with credit, and nothing it says is markup", () =>
    Effect.gen(function* () {
      const { credit, placeOf } = yield* Effect.provide(shown, Somewhere)

      assert.strictEqual(placeOf("192.0.2.1"), "192.0.2.1 (Tiny &#38; Far)")
      assert.strictEqual(placeOf("10.0.0.1"), "10.0.0.1")
      assert.strictEqual(placeOf("<b>"), "&#60;b&#62;")
      assert.include(credit, "By &#60;Us&#62;")
    }),
  )

  it.effect("is nowhere to be seen without a file", () =>
    Effect.gen(function* () {
      const { credit, placeOf } = yield* Effect.provide(shown, Whereabouts.layer)

      assert.strictEqual(placeOf("192.0.2.1"), "192.0.2.1")
      assert.strictEqual(credit, "")
    }),
  )

  it.effect("stops the server when the file is missing or is something else", () =>
    Effect.gen(function* () {
      const files = yield* FileSystem.FileSystem
      const directory = yield* files.makeTempDirectoryScoped()
      const settings = yield* Settings
      yield* files.writeFileString(`${directory}/page.mmdb`, "<html>")
      const refusals = yield* Effect.forEach(
        [
          { source: "DbIp", file: `${directory}/page.mmdb` } as const,
          { source: "MaxMind", file: `${directory}/none.mmdb` } as const,
        ],
        (locations) =>
          Effect.flip(
            Effect.provide(
              shown,
              Whereabouts.layer.pipe(
                Layer.provide(
                  Layer.succeed(Settings, { ...settings, locations: Option.some(locations) }),
                ),
              ),
            ),
          ),
      )

      assert.deepStrictEqual(
        refusals.map(({ message }) => message.split(" ")[0]),
        ["OIDC_LOCATIONS_DBIP_FILE", "OIDC_LOCATIONS_MAXMIND_FILE"],
      )
    }),
  )

  it.effect("comes from one file", () =>
    Effect.gen(function* () {
      const none = yield* read({})
      const dbIp = yield* read({ OIDC_LOCATIONS_DBIP_FILE: "/a" })
      const maxMind = yield* read({ OIDC_LOCATIONS_MAXMIND_FILE: "/b" })
      const both = yield* Effect.flip(
        read({ OIDC_LOCATIONS_DBIP_FILE: "/a", OIDC_LOCATIONS_MAXMIND_FILE: "/b" }),
      )

      assert.isTrue(Option.isNone(none))
      assert.deepStrictEqual(dbIp, Option.some({ source: "DbIp", file: "/a" }))
      assert.deepStrictEqual(maxMind, Option.some({ source: "MaxMind", file: "/b" }))
      assert.strictEqual(both._tag, "SettingsInvalid")
    }),
  )
})

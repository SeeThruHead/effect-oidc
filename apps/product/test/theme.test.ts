import { ClientId } from "@effect-oidc/provider/identifier/Ids"
import { Pages } from "@effect-oidc/provider/pages/Pages"
import { clientWith } from "@effect-oidc/provider/testing/Samples"
import { BunServices } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { Context, Effect, FileSystem, Layer, Option } from "effect"
import { Headers, HttpRouter, HttpServer } from "effect/http"
import { shown } from "../src/admin/ThemeRoutes.ts"
import * as Server from "../src/app/Server.ts"
import { Settings } from "../src/app/Settings.ts"
import * as ProductPages from "../src/pages/ProductPages.ts"
import * as Product from "./Product.ts"

const THEME = {
  light: { accent: "#7a1f5c" },
  shape: { font: "Georgia, serif", radius: 0, spacing: 1.25, layout: "start" },
  links: [{ text: "Help", href: "https://help.example/" }],
  words: { cancel: "Never mind" },
  languages: { fr: { signIn: "Se connecter" } },
  apps: { grafana: { light: { accent: "#c4161c" }, words: { signIn: "Sign in to Grafana" } } },
}

const STATES = [
  "sign-in",
  "sign-in-again",
  "consent",
  "device",
  "device-done",
  "approval-done",
  "sign-out",
  "signed-out",
  "error",
] as const

const themedWith = Effect.fnUntraced(function* (files: Readonly<Record<string, string>>) {
  const fs = yield* FileSystem.FileSystem
  const directory = yield* fs.makeTempDirectoryScoped()
  yield* Effect.forEach(Object.entries(files), ([name, text]) =>
    fs.writeFileString(`${directory}/${name}`, text),
  )

  return yield* Effect.provide(Settings, Product.configured({ OIDC_THEME_DIR: directory }))
})

const refusalOf = (files: Readonly<Record<string, string>>) =>
  Effect.map(Effect.flip(themedWith(files)), (error) => String(error))

layer(BunServices.layer)("a theme folder", (it) => {
  it.effect("sets the whole theme, a stylesheet, and an app's own", () =>
    Effect.gen(function* () {
      const settings = yield* themedWith({
        "theme.json": JSON.stringify(THEME),
        "theme.css": "main { box-shadow: none }",
      })
      const { apps, pictures, theme } = settings.branding
      const pages = ProductPages.pagesFor(theme, false)
      const gallery = STATES.map((state) => shown(pages, state, "An app"))
      const grafana = ProductPages.pagesFor(apps["grafana"] ?? theme, false)

      assert.strictEqual(theme.palette.light.accent, "#7a1f5c")
      assert.strictEqual(theme.stylesheet, "/branding/theme.css")
      assert.deepInclude(
        pictures.map(({ path, type }) => ({ path, type })),
        {
          path: "/branding/theme.css",
          type: "text/css",
        },
      )
      assert.isTrue(gallery.every((page) => page.includes("--accent: #7a1f5c")))
      assert.isTrue(gallery.every((page) => page.includes('href="/branding/theme.css"')))
      assert.isTrue(gallery.every((page) => page.includes("<footer>")))
      assert.include(shown(grafana, "sign-in", "Grafana"), "--accent: #c4161c")
      assert.include(shown(grafana, "sign-in", "Grafana"), "Sign in to Grafana")
    }),
  )

  it.effect("is the plain theme when the folder has neither file", () =>
    Effect.gen(function* () {
      const settings = yield* themedWith({})

      assert.isUndefined(settings.branding.theme.stylesheet)
      assert.deepStrictEqual(settings.branding.apps, {})
    }),
  )

  it.effect("stops the product when it cannot be read, or its stylesheet is too big", () =>
    Effect.gen(function* () {
      const refusals = yield* Effect.all([
        refusalOf({ "theme.json": JSON.stringify({ light: { text: "#eeeeee" } }) }),
        refusalOf({
          "theme.json": JSON.stringify({ apps: { a: { dark: { accent: "#222222" } } } }),
        }),
        refusalOf({ "theme.json": "{ not json" }),
        refusalOf({ "theme.css": "a{}".repeat(70_000) }),
      ])

      assert.isTrue(refusals.every((said) => said.includes("OIDC_THEME_DIR")))
    }),
  )
})

describe("the product's pages", () => {
  layer(BunServices.layer)("for an app with a theme of its own", (it) => {
    it.effect("are in that theme, and in the language the app asked for", () =>
      Effect.gen(function* () {
        const settings = yield* themedWith({ "theme.json": JSON.stringify(THEME) })
        const pages = yield* Effect.provide(
          Pages,
          ProductPages.layer.pipe(Layer.provide(Layer.succeed(Settings, settings))),
        )
        const view = {
          action: "/a",
          cancel: "/c",
          loginHint: "",
          again: undefined,
          keep: undefined,
          problem: undefined,
        }
        const own = pages.signIn({ ...view, client: clientWith({ id: ClientId.make("grafana") }) })
        const other = pages.signIn({ ...view, client: clientWith(), locales: ["fr"] })
        const consent = pages.consent({
          client: clientWith({ id: ClientId.make("grafana") }),
          account: "ada",
          scopes: [],
          details: [],
          action: "/a",
          cancel: "/c",
        })

        assert.include(own, "--accent: #c4161c")
        assert.include(consent, "--accent: #c4161c")
        assert.include(other, "--accent: #7a1f5c")
        assert.include(other, '<html lang="fr">')
        assert.include(other, "Se connecter")
      }),
    )
  })
})

class Site extends Context.Service<
  Site,
  { readonly send: (request: Request) => Effect.Effect<Response> }
>()("@effect-oidc/product/test/ThemeSite") {
  static readonly layer = Layer.effect(
    Site,
    Effect.gen(function* () {
      const configured = yield* Settings
      const { handler } = HttpRouter.toWebHandler(
        Server.layer.pipe(
          Layer.provide(Layer.succeed(Settings, configured)),
          Layer.provide(BunServices.layer),
          Layer.provide(HttpServer.layerServices),
        ),
        { disableLogger: true },
      )

      return Site.of({ send: (request) => Effect.promise(() => handler(request)) })
    }),
  )
}

layer(Site.layer.pipe(Layer.provideMerge(Product.layer)), { excludeTestServices: true })(
  "the theme in the admin",
  (it) => {
    it.effect("shows an admin every page in every state, and nobody else", () =>
      Effect.gen(function* () {
        const settings = yield* Settings
        const { as } = yield* Product.person("themer", { admin: true })
        const plain = yield* Product.person("unthemed")
        const site = yield* Site
        const get = (path: string, headers: Headers.Headers) =>
          site.send(new Request(`${Product.origin}${path}`, { headers, redirect: "manual" }))
        const overview = yield* get("/admin/theme", as.headers)
        const states = yield* Effect.forEach(STATES, (state) =>
          get(`/admin/theme/${state}?app=nobody`, as.headers),
        )
        const refused = yield* get("/admin/theme/sign-in", plain.as.headers)
        const text = yield* Effect.promise(() => overview.text())

        assert.strictEqual(overview.status, 200)
        assert.include(text, "/admin/theme/consent")
        assert.isTrue(states.every(({ status }) => status === 200))
        assert.notStrictEqual(refused.status, 200)
        assert.isTrue(Option.isNone(Option.fromUndefinedOr(settings.branding.theme.stylesheet)))
      }),
    )
  },
)

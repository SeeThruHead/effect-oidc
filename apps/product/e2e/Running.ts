import { Authentication, Client } from "@effect-oidc/provider/client/Client"
import { ClientId, Scope } from "@effect-oidc/provider/identifier/Ids"
import * as Table from "@effect-oidc/provider/storage/Table"
import { RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import { BunHttpServer, BunServices } from "@effect/platform-bun"
import { ConfigProvider, Context, Effect, FileSystem, Layer, Option, Ref, Schema } from "effect"
import { HttpRouter, HttpServerResponse } from "effect/http"
import { OtlpExporter } from "effect/observability"
import { chromium, type BrowserContext, type Page } from "playwright"
import * as Server from "../src/app/Server.ts"
import { Settings } from "../src/app/Settings.ts"
import * as Telemetry from "../src/app/Telemetry.ts"

const PORT = 18_090

export const origin = `http://localhost:${PORT}`

export const callback = `${origin}/app/callback`

const app = Client.make({
  id: ClientId.make("app"),
  name: "Sprocket",
  application: "Native",
  authentication: Authentication.cases.Public.make({}),
  redirectUris: [RedirectUri.make(callback)],
  grantTypes: ["authorization_code"],
  responseTypes: ["code"],
  scopes: ["openid", "profile", "groups"].map((name) => Scope.make(name)),
  consent: "Implicit",
  pkce: "Required",
  idTokenAlgorithm: "ES256",
  metadata: {},
})

const FRONT_ENDS = new URL("../front-ends", import.meta.url).pathname

export const frontEnd = `${origin}/ui/`

export const reactFrontEnd = `${origin}/react/`

const FRONT_END_FILES = [
  ["/ui/", "plain/index.html", "text/html; charset=utf-8"],
  ["/ui/app.js", "plain/app.js", "text/javascript"],
  ["/react/", "react/index.html", "text/html; charset=utf-8"],
  ["/react/style.css", "react/style.css", "text/css"],
  ["/ui/style.css", "plain/style.css", "text/css"],
] as const

const reactBundle = Effect.promise(() =>
  Bun.build({ entrypoints: [`${FRONT_ENDS}/react/main.tsx`], target: "browser" }),
).pipe(
  Effect.flatMap(({ outputs }) => Effect.promise(() => outputs[0]?.text() ?? Promise.resolve(""))),
)

const FRONT_END_HEADERS = {
  "content-security-policy": `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' https:; connect-src ${origin}; form-action 'none'; frame-ancestors 'none'; base-uri 'none'`,
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
}

export class Told extends Context.Service<Told, Ref.Ref<ReadonlyArray<string>>>()(
  "@effect-oidc/product/e2e/Told",
) {}

const appPath = HttpRouter.schemaPathParams(Schema.Struct({ name: Schema.String }))

const tell = (told: Ref.Ref<ReadonlyArray<string>>, how: string) =>
  Effect.orDie(appPath).pipe(
    Effect.tap(({ name }) => Ref.update(told, (all) => [...all, `${how} ${name}`])),
    Effect.as(HttpServerResponse.text("told")),
  )

const App = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const clients = yield* Table.make("clients", Client)
    yield* Effect.orDie(clients.put(app.id, app, {}))
    yield* router.add("GET", "/app/callback", HttpServerResponse.text("back in the app"))
    yield* router.add("GET", "/apps/:name/callback", HttpServerResponse.text("in the app"))
    const told = yield* Told
    yield* router.add("POST", "/apps/:name/back", tell(told, "back"))
    yield* router.add("GET", "/apps/:name/front", tell(told, "front"))
    const bundle = yield* reactBundle
    yield* router.add(
      "GET",
      "/react/app.js",
      HttpServerResponse.text(bundle, {
        contentType: "text/javascript",
        headers: FRONT_END_HEADERS,
      }),
    )
    yield* Effect.forEach(FRONT_END_FILES, ([path, file, type]) =>
      router.add(
        "GET",
        path,
        Effect.map(
          Effect.promise(() => Bun.file(`${FRONT_ENDS}/${file}`).text()),
          (text) =>
            HttpServerResponse.text(text, { contentType: type, headers: FRONT_END_HEADERS }),
        ),
      ),
    )
  }),
)

class BrowserFailed extends Schema.TaggedError<BrowserFailed, { readonly brand: unique symbol }>()(
  "BrowserFailed",
  { cause: Schema.Defect() },
) {}

export const act = <A>(run: () => Promise<A>) =>
  Effect.tryPromise({ try: run, catch: (cause) => new BrowserFailed({ cause }) })

const launchBrowser = Effect.acquireRelease(
  act(() => chromium.launch({ executablePath: Bun.env["CHROMIUM"] ?? "/usr/bin/chromium" })),
  (browser) => Effect.ignore(act(() => browser.close())),
)

export class Running extends Context.Service<
  Running,
  {
    readonly setupLink: Effect.Effect<string>
    readonly adminToken: Effect.Effect<string>
    readonly newPerson: Effect.Effect<BrowserContext, BrowserFailed>
    readonly flush: Effect.Effect<void>
    readonly told: Effect.Effect<ReadonlyArray<string>>
  }
>()("@effect-oidc/product/e2e/Running") {
  static readonly layerWith = (changes: Readonly<Record<string, string>>) =>
    Layer.effect(
      Running,
      Effect.gen(function* () {
        const files = yield* FileSystem.FileSystem
        const directory = yield* files.makeTempDirectoryScoped()
        yield* files.writeFileString(
          `${directory}/wrapping-key`,
          "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        )
        yield* files.writeFileString(
          `${directory}/logo.svg`,
          `<svg xmlns="http://www.w3.org/2000/svg" width="40" height="30"><rect width="40" height="30" fill="#8a1c5b"/></svg>`,
        )
        const Configured = Settings.layer.pipe(
          Layer.provide(
            ConfigProvider.layer(
              ConfigProvider.fromUnknown({
                OIDC_ISSUER: origin,
                OIDC_APP_NAME: "Test ID",
                OIDC_DATA_DIR: directory,
                OIDC_WRAPPING_KEY_FILE: `${directory}/wrapping-key`,
                OIDC_PASSWORDS: "true",
                ...changes,
                OIDC_ALLOWED_NETWORKS: "127.0.0.0/8,::1/128",
                OIDC_ACCENT: "#8a1c5b",
                OIDC_LOGO_FILE: `${directory}/logo.svg`,
              }),
            ),
          ),
          Layer.provide(BunServices.layer),
        )
        const telemetry = yield* Layer.build(Telemetry.layer.pipe(Layer.provide(Configured)))
        const told = yield* Ref.make<ReadonlyArray<string>>([])
        yield* Layer.build(
          HttpRouter.serve(
            App.pipe(Layer.provideMerge(Server.layer), Layer.provide(Layer.succeed(Told, told))),
          ).pipe(
            Layer.provide(BunHttpServer.layer({ port: PORT })),
            Layer.provide(Configured),
            Layer.provide(BunServices.layer),
            Layer.provide(Layer.succeedContext(telemetry)),
          ),
        )
        const flusher = Context.getOption(telemetry, OtlpExporter.Flusher)
        const browser = yield* launchBrowser

        const kept = (name: string) =>
          Effect.map(Effect.orDie(files.readFileString(`${directory}/${name}`)), (text) =>
            text.trim(),
          )

        return Running.of({
          setupLink: kept("setup-link"),
          adminToken: kept("admin-token"),
          newPerson: act(() => browser.newContext()),
          flush: Option.match(flusher, { onNone: () => Effect.void, onSome: ({ flush }) => flush }),
          told: Ref.get(told),
        })
      }),
    ).pipe(Layer.provide(BunServices.layer))

  static readonly layer = Running.layerWith({})
}

export const withAuthenticator = Effect.fnUntraced(function* (page: Page) {
  const session = yield* act(() => page.context().newCDPSession(page))
  yield* act(() => session.send("WebAuthn.enable"))
  yield* act(() =>
    session.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    }),
  )
})

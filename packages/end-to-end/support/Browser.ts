import { account, secondAccount } from "./Provider.ts"
import * as HttpEndpoints from "@effect-oidc/provider/http/HttpEndpoints"
import { SessionManagement } from "@effect-oidc/provider/session-management/SessionManagement"
import { Authenticator, AuthenticatorError } from "@effect-oidc/provider/pages/Authenticator"
import type { FeatureError } from "@effect-oidc/provider/feature/Features"
import * as InteractionRoutes from "@effect-oidc/provider/pages/InteractionRoutes"
import * as OidcApi from "@effect-oidc/provider/http-api/OidcApi"
import * as LogoutRoutes from "@effect-oidc/provider/pages/LogoutRoutes"
import { Pages } from "@effect-oidc/provider/pages/Pages"
import { Checker } from "@effect-oidc/provider/steps/Checker"
import { StepFlow } from "@effect-oidc/provider/steps/StepFlow"
import * as StepRoutes from "@effect-oidc/provider/steps/StepRoutes"
import { Array, Context, Effect, Layer, Option, Record, Redacted, Ref, Schema } from "effect"
import { HttpRouter, HttpServer, HttpServerRequest, HttpServerResponse } from "effect/http"
import { HttpApiBuilder } from "effect/http-api"
import * as Provider from "./Provider.ts"

export type Reply = {
  readonly status: number
  readonly location: URL
  readonly headers: Headers
  readonly body: string
  readonly json: Schema.Json | undefined
}

type Form = Readonly<Record<string, string>>

export type Visitor = {
  readonly get: (url: string, headers?: Record<string, string>) => Effect.Effect<Reply>
  readonly post: (url: string, form: Form, headers?: Record<string, string>) => Effect.Effect<Reply>
  readonly send: (url: string, init: RequestInit) => Effect.Effect<Reply>
  readonly cookies: Effect.Effect<Readonly<Record<string, string>>>
  readonly forget: (name: string) => Effect.Effect<void>
}

const TestAuthenticator = Layer.succeed(
  Authenticator,
  Authenticator.of({
    check: ({ password, username }) => {
      if (Redacted.value(password) === "broken")
        return Effect.fail(new AuthenticatorError({ cause: "broken" }))
      const known = [account, secondAccount].find((each) => each.id === username)
      const verified = Option.map(Option.fromUndefinedOr(known), ({ id }) => ({
        account: id,
        acr: "1",
        amr: ["pwd"],
      }))

      return Effect.succeed(Option.filter(verified, () => Redacted.value(password) === "right"))
    },
  }),
)

const urlOf = (url: string): string => new URL(url, Provider.issuer).href

const decodeJson = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Json))

const jsonOf = (body: string): Schema.Json | undefined => Option.getOrUndefined(decodeJson(body))

const isExpired = (cookie: string): boolean => /max-age=0/i.test(cookie)

const pairOf = (cookie: string): readonly [string, string] => {
  const [name = "", value = ""] = (cookie.split(";")[0] ?? "").split("=")

  return [name, value]
}

const kept = (
  jar: Readonly<Record<string, string>>,
  set: ReadonlyArray<string>,
): Readonly<Record<string, string>> =>
  Array.reduce(set, jar, (all, cookie) => {
    const [name, value] = pairOf(cookie)

    return isExpired(cookie) ? Record.remove(all, name) : { ...all, [name]: value }
  })

type Routes = Layer.Layer<never, FeatureError, HttpRouter.HttpRouter>

type AllFeatures = Layer.Success<ReturnType<typeof Provider.layer>>

type BareFeatures = Layer.Success<ReturnType<typeof Provider.layerBare>>

export class Site extends Context.Service<Site, { readonly visitor: Effect.Effect<Visitor> }>()(
  "@effect-oidc/end-to-end/Site",
) {
  static readonly serving = (routes: Routes) =>
    Layer.effect(
      Site,
      Effect.gen(function* () {
        const app = yield* HttpRouter.toHttpEffect(routes)

        const visitor = Effect.gen(function* () {
          const jar = yield* Ref.make<Readonly<Record<string, string>>>({})

          const send = Effect.fnUntraced(function* (url: string, init: RequestInit) {
            const cookies = yield* Ref.get(jar)
            const headers = new Headers(init.headers)
            headers.set(
              "cookie",
              Object.entries(cookies)
                .map(([name, value]) => `${name}=${value}`)
                .join("; "),
            )
            const request = HttpServerRequest.fromWeb(new Request(urlOf(url), { ...init, headers }))
            const response = yield* app.pipe(
              Effect.provideService(HttpServerRequest.HttpServerRequest, request),
              Effect.scoped,
              Effect.orDie,
            )
            const web = HttpServerResponse.toWeb(response)
            yield* Ref.update(jar, (current) => kept(current, web.headers.getSetCookie()))
            const body = yield* Effect.promise(() => web.text())
            const reply: Reply = {
              status: web.status,
              location: new URL(web.headers.get("location") ?? "about:blank", Provider.issuer),
              headers: web.headers,
              body,
              json: jsonOf(body),
            }

            return reply
          })

          const visits: Visitor = {
            send,
            get: (url, headers = {}) => send(url, { headers }),
            post: (url, form, headers = {}) =>
              send(url, {
                method: "POST",
                headers,
                body: new URLSearchParams(form),
              }),
            cookies: Ref.get(jar),
            forget: (name) => Ref.update(jar, Record.remove(name)),
          }

          return visits
        })

        return Site.of({ visitor })
      }),
    )

  static readonly layerWith = (settings: Parameters<typeof InteractionRoutes.layerOptions>[0]) =>
    Layer.unwrap(
      Effect.map(Effect.context<AllFeatures | Pages>(), (context) =>
        Site.serving(
          Layer.mergeAll(
            HttpEndpoints.layer,
            InteractionRoutes.layer,
            LogoutRoutes.layer,
            SessionManagement.layer,
          ).pipe(
            Layer.provide(InteractionRoutes.layerOptions(settings)),
            Layer.provide(TestAuthenticator),
            Layer.provide(Layer.succeedContext(context)),
          ),
        ),
      ),
    ).pipe(Layer.provide(Pages.layer))

  static readonly layer = Site.layerWith({ stateCookie: true })

  static readonly layerSteps = (origins: ReadonlyArray<string>) =>
    Layer.unwrap(
      Effect.map(Effect.context<AllFeatures | Pages>(), (context) =>
        Site.serving(
          Layer.mergeAll(
            HttpEndpoints.layer,
            InteractionRoutes.layer,
            StepRoutes.layer({ origins }),
          ).pipe(
            Layer.provide(StepFlow.layer),
            Layer.provide(Checker.layerAuthenticator),
            Layer.provide(InteractionRoutes.layerOptions({ stateCookie: false })),
            Layer.provide(TestAuthenticator),
            Layer.provide(Layer.succeedContext(context)),
          ),
        ),
      ),
    ).pipe(Layer.provide(Pages.layer))

  static readonly layerHttpApi = Layer.unwrap(
    Effect.map(Effect.context<AllFeatures | Pages>(), (context) =>
      Site.serving(
        Layer.mergeAll(
          HttpApiBuilder.layer(OidcApi.OidcApi, { openapiPath: "/openapi.json" }).pipe(
            Layer.provide(OidcApi.layer),
            Layer.provide(HttpServer.layerServices),
          ),
          HttpEndpoints.layerExcept(OidcApi.servedNames),
          InteractionRoutes.layer,
        ).pipe(
          Layer.provide(InteractionRoutes.layerOptions({ stateCookie: false })),
          Layer.provide(TestAuthenticator),
          Layer.provide(Layer.succeedContext(context)),
        ),
      ),
    ),
  ).pipe(Layer.provide(Pages.layer))

  static readonly layerBare = Layer.unwrap(
    Effect.map(Effect.context<BareFeatures | Pages>(), (context) =>
      Site.serving(
        Layer.mergeAll(HttpEndpoints.layer, InteractionRoutes.layer).pipe(
          Layer.provide(InteractionRoutes.layerOptions({ stateCookie: false })),
          Layer.provide(TestAuthenticator),
          Layer.provide(Layer.succeedContext(context)),
        ),
      ),
    ),
  ).pipe(Layer.provide(Pages.layer))
}

export const visitor = Effect.flatMap(Site, (site) => site.visitor)

export const layer = (config: Parameters<typeof Provider.layer>[0] = {}) =>
  Site.layer.pipe(Layer.provideMerge(Provider.layer(config)))

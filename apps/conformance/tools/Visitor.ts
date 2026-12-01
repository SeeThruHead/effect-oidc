import { Context, Effect, Layer, Option, Schema } from "effect"
import { chromium, type BrowserContext, type Page } from "playwright"

const OP = "https://op.test:9443"

const RULES = "MAP op.test:9443 127.0.0.1:19443, MAP localhost.emobix.co.uk:8443 127.0.0.1:18443"

const STEPS = 6

export class VisitFailed extends Schema.TaggedError<
  VisitFailed,
  { readonly brand: unique symbol }
>()("VisitFailed", { cause: Schema.Defect() }) {}

const attempt = <A>(run: () => Promise<A>) =>
  Effect.tryPromise({ try: run, catch: (cause) => new VisitFailed({ cause }) })

export type Seen = { readonly url: string; readonly png: string }

const isOurs = (page: Page): boolean => page.url().startsWith(OP)

const shot = Effect.fnUntraced(function* (page: Page) {
  const bytes = yield* attempt(() => page.screenshot())
  const seen: Seen = { url: page.url(), png: bytes.toString("base64") }

  return seen
})

const has = (page: Page, selector: string) =>
  Effect.map(
    attempt(() => page.locator(selector).count()),
    (count) => count > 0,
  )

const press = (page: Page, selector: string) =>
  attempt(() => Promise.all([page.waitForLoadState("load"), page.locator(selector).click()])).pipe(
    Effect.andThen(attempt(() => page.waitForTimeout(400))),
  )

const signIn = Effect.fnUntraced(function* (page: Page) {
  yield* attempt(() => page.locator("[name=username]").fill("foo"))
  yield* attempt(() => page.locator("[name=password]").fill("bar"))
  yield* press(page, "#sign-in")
})

const actionOn = Effect.fnUntraced(function* (page: Page, stopAtSignIn: boolean) {
  if (!isOurs(page)) return Option.none()
  const [asksSignIn, asksConsent, asksSignOut] = yield* Effect.all([
    has(page, "#sign-in"),
    has(page, "#allow"),
    has(page, "#sign-out"),
  ])
  if (asksSignIn && stopAtSignIn) return Option.none()
  if (asksSignIn) return Option.some(signIn(page))
  if (asksConsent) return Option.some(press(page, "#allow"))

  return asksSignOut ? Option.some(press(page, "#sign-out")) : Option.none()
})

export class Visitor extends Context.Service<
  Visitor,
  {
    readonly visit: (
      url: string,
      stopAtSignIn: boolean,
    ) => Effect.Effect<Option.Option<Seen>, VisitFailed>
  }
>()("@effect-oidc/conformance/Visitor") {
  static readonly layer = Layer.effect(
    Visitor,
    Effect.gen(function* () {
      const browser = yield* Effect.acquireRelease(
        attempt(() =>
          chromium.launch({
            executablePath: Bun.env["CHROMIUM"] ?? "/usr/bin/chromium",
            args: [`--host-resolver-rules=${RULES}`, "--ignore-certificate-errors"],
          }),
        ),
        (opened) => Effect.ignore(attempt(() => opened.close())),
      )
      const context: BrowserContext = yield* attempt(() =>
        browser.newContext({
          ignoreHTTPSErrors: true,
          viewport: { width: 900, height: 620 },
        }),
      )

      const follow = Effect.fnUntraced(function* (
        page: Page,
        stopAtSignIn: boolean,
        steps: number,
        last: Option.Option<Seen>,
      ): Effect.fn.Return<Option.Option<Seen>, VisitFailed> {
        const isConsent = yield* has(page, "#allow")
        const seen = isOurs(page) && !isConsent ? yield* Effect.asSome(shot(page)) : last
        const action = yield* actionOn(page, stopAtSignIn)
        if (Option.isNone(action) || steps === 0) return seen
        yield* action.value

        return yield* follow(page, stopAtSignIn, steps - 1, seen)
      })

      const visit = Effect.fn("Visitor.visit")(function* (url: string, stopAtSignIn: boolean) {
        const page = yield* attempt(() => context.newPage())
        yield* attempt(() => page.goto(url, { waitUntil: "load" }))
        yield* attempt(() => page.waitForTimeout(300))

        return yield* follow(page, stopAtSignIn, STEPS, Option.none())
      })

      return Visitor.of({ visit })
    }),
  )
}

import { Context, DateTime, Duration, Effect, Layer, Option, Schema } from "effect"
import { Endings } from "../account/Endings.ts"
import { Subjects } from "../account/Subjects.ts"
import { AuthorizationRequest } from "../authorization/AuthorizationRequest.ts"
import type { Feature } from "../feature/Feature.ts"
import * as Features from "../feature/Features.ts"
import { SignIn, beganAsOf } from "../grant/Grant.ts"
import { SecretHash, type BrowserToken, type Subject } from "../identifier/Ids.ts"
import {
  HolderUnavailable,
  SignInHolders,
  type Found,
  type SignInHolder,
  type Wanted,
} from "../interaction/SignInHolders.ts"
import * as Rule from "../rule/Rule.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Table from "../storage/Table.ts"
import * as HeldPolicy from "./HeldPolicy.ts"

const LIFETIME = Duration.minutes(2)

const Held = Schema.Struct({
  id: Schema.String,
  request: SecretHash,
  loginHint: Schema.optionalKey(Schema.String),
  signIn: SignIn,
  taken: Schema.Boolean,
  expiresAt: Schema.DateTimeUtc,
})
type Held = typeof Held.Type

const encodeRequest = Schema.encodeEffect(
  Schema.fromJsonString(Schema.toCodecJson(AuthorizationRequest)),
)

const unavailable = Effect.mapError((cause: unknown) => new HolderUnavailable({ cause }))

type Asked = Pick<Wanted, "request" | "session"> & {
  readonly id: string
  readonly now: DateTime.Utc
  readonly fingerprint: SecretHash
  readonly subject: Subject
  readonly times: number
}

const isOtherSubject = ({ request, subject }: Asked): boolean =>
  request.subject !== undefined && request.subject !== subject

const isOtherHint = (held: Held, { request }: Asked): boolean =>
  request.loginHint !== undefined && request.loginHint !== held.loginHint

const factsOf = (held: Held, asked: Asked): HeldPolicy.HeldFacts => ({
  taken: held.taken,
  ended: beganAsOf(held.signIn) < asked.times,
  now: DateTime.toEpochMillis(asked.now),
  expiresAt: DateTime.toEpochMillis(held.expiresAt),
  isItsOwn: held.request === asked.fingerprint,
  promptNone: asked.request.prompts.includes("none"),
  promptLogin: asked.request.prompts.includes("login"),
  otherHint: isOtherSubject(asked) || isOtherHint(held, asked),
  signedIn: Option.isSome(asked.session),
  otherAccount: Option.exists(
    asked.session,
    ({ signIn }) => signIn.account !== held.signIn.account,
  ),
})

const nothing: Found = { _tag: "Nothing" }

const foundAs =
  (asked: Asked) =>
  (held: Held): Table.Change<Held, Found> => {
    if (held.id !== asked.id) return { value: held, result: nothing }

    const { facts, outcome } = Rule.decide(HeldPolicy.take, factsOf(held, asked))
    const value = { ...held, taken: facts.taken }
    if (outcome === "Contested") return { value, result: { _tag: "Contested" } }
    if (outcome !== "Taken") return { value, result: nothing }

    return { value, result: { _tag: "Taken", signIn: held.signIn, isItsOwn: facts.isItsOwn } }
  }

export class HeldSignIn extends Context.Service<HeldSignIn, Feature>()(
  "@effect-oidc/provider/held-sign-in/HeldSignIn",
) {
  static readonly layer = Features.layer(
    HeldSignIn,
    Effect.gen(function* () {
      const endings = yield* Endings
      const secrets = yield* Secrets
      const subjects = yield* Subjects
      const table = yield* Table.make("held-sign-ins", Held)

      const fingerprintOf = (request: AuthorizationRequest) =>
        Effect.flatMap(Effect.orDie(encodeRequest(request)), secrets.hash)

      const keyOf = (browser: BrowserToken) => secrets.hash(browser)

      const hold: SignInHolder["hold"] = Effect.fn("HeldSignIn.hold")(function* ({
        browser,
        request,
        signIn,
      }) {
        const now = yield* DateTime.now
        const key = yield* keyOf(browser)
        const id = yield* secrets.mintId((text) => text)
        const expiresAt = DateTime.addDuration(now, LIFETIME)
        const { loginHint } = request
        const held: Held = {
          id,
          request: yield* fingerprintOf(request),
          ...(loginHint === undefined ? {} : { loginHint }),
          signIn,
          taken: false,
          expiresAt,
        }

        yield* table.put(key, held, { expiresAt })
      }, unavailable)

      const askedOf = Effect.fnUntraced(function* (
        { client, request, session }: Wanted,
        { id, signIn }: Held,
      ) {
        const now = yield* DateTime.now
        const { times } = yield* endings.of(signIn.account)
        const subject = yield* subjects.of(client, signIn.account)
        const fingerprint = yield* fingerprintOf(request)
        const asked: Asked = { id, now, times, subject, fingerprint, request, session }

        return asked
      })

      const take: SignInHolder["take"] = Effect.fn("HeldSignIn.take")(function* (wanted) {
        const key = yield* keyOf(wanted.browser)
        const held = yield* table.find(key)
        if (Option.isNone(held)) return nothing

        const asked = yield* askedOf(wanted, held.value)
        const found = yield* table.change(key, foundAs(asked))

        return Option.getOrElse(found, () => nothing)
      }, unavailable)

      const drop: SignInHolder["drop"] = Effect.fn("HeldSignIn.drop")(function* (browser) {
        const key = yield* keyOf(browser)
        yield* table.remove(key)
      }, unavailable)

      return [SignInHolders.entry("held", { hold, take, drop })]
    }),
  ).pipe(Layer.provide(Endings.layer))
}

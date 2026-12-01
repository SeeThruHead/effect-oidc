import { Context, DateTime, Duration, Effect, Option, Schema } from "effect"
import { AuthorizationRequest } from "../authorization/AuthorizationRequest.ts"
import type { Feature } from "../feature/Feature.ts"
import * as Features from "../feature/Features.ts"
import { SignIn } from "../grant/Grant.ts"
import { SecretHash, type BrowserToken } from "../identifier/Ids.ts"
import {
  HolderUnavailable,
  SignInHolders,
  type SignInHolder,
} from "../interaction/SignInHolders.ts"
import * as Rule from "../rule/Rule.ts"
import type { Session } from "../session/Sessions.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Table from "../storage/Table.ts"
import * as HeldPolicy from "./HeldPolicy.ts"

const LIFETIME = Duration.minutes(5)

const Held = Schema.Struct({
  request: SecretHash,
  signIn: SignIn,
  taken: Schema.Boolean,
  expiresAt: Schema.DateTimeUtc,
})
type Held = typeof Held.Type

const encodeRequest = Schema.encodeEffect(
  Schema.fromJsonString(Schema.toCodecJson(AuthorizationRequest)),
)

const unavailable = Effect.mapError((cause: unknown) => new HolderUnavailable({ cause }))

type Asked = {
  readonly now: DateTime.Utc
  readonly fingerprint: SecretHash
  readonly request: AuthorizationRequest
  readonly session: Option.Option<Session>
}

const factsOf = (held: Held, { fingerprint, now, request, session }: Asked) => ({
  taken: held.taken,
  now: DateTime.toEpochMillis(now),
  expiresAt: DateTime.toEpochMillis(held.expiresAt),
  isItsOwn: held.request === fingerprint,
  promptNone: request.prompts.includes("none"),
  promptLogin: request.prompts.includes("login"),
  signedIn: Option.isSome(session),
  otherAccount: Option.exists(session, ({ signIn }) => signIn.account !== held.signIn.account),
})

const takenAs =
  (asked: Asked) =>
  (held: Held): Table.Change<Held, Option.Option<{ signIn: SignIn; isItsOwn: boolean }>> => {
    const { facts, outcome } = Rule.decide(HeldPolicy.take, factsOf(held, asked))
    const value = { ...held, taken: facts.taken }
    if (outcome !== "Taken") return { value, result: Option.none() }

    return { value, result: Option.some({ signIn: held.signIn, isItsOwn: facts.isItsOwn }) }
  }

export class HeldSignIn extends Context.Service<HeldSignIn, Feature>()(
  "@effect-oidc/provider/held-sign-in/HeldSignIn",
) {
  static readonly layer = Features.layer(
    HeldSignIn,
    Effect.gen(function* () {
      const secrets = yield* Secrets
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
        const expiresAt = DateTime.addDuration(now, LIFETIME)
        const fingerprint = yield* fingerprintOf(request)

        yield* table.put(
          key,
          { request: fingerprint, signIn, taken: false, expiresAt },
          { expiresAt },
        )
      }, unavailable)

      const take: SignInHolder["take"] = Effect.fn("HeldSignIn.take")(function* ({
        browser,
        request,
        session,
      }) {
        const now = yield* DateTime.now
        const key = yield* keyOf(browser)
        const fingerprint = yield* fingerprintOf(request)
        const taken = yield* table.change(key, takenAs({ now, fingerprint, request, session }))

        return Option.flatten(taken)
      }, unavailable)

      const drop: SignInHolder["drop"] = Effect.fn("HeldSignIn.drop")(function* (browser) {
        const key = yield* keyOf(browser)
        yield* table.remove(key)
      }, unavailable)

      return [SignInHolders.entry("held", { hold, take, drop })]
    }),
  )
}

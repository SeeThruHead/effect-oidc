import { Array, Context, Effect, Layer, Option, Schema } from "effect"
import type { Client } from "../client/Client.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import type { Answer as Reply } from "../endpoint/Endpoint.ts"
import { AccountProvider } from "../account/AccountProvider.ts"
import { AccountId, Scope } from "../identifier/Ids.ts"
import { WebUrl } from "../identifier/Uris.ts"
import {
  InteractionGone,
  Interactions,
  InteractionsUnavailable,
  SignInHeld,
  type InteractionError,
  type Shown,
  type Visit,
} from "../interaction/Interactions.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Table from "../storage/Table.ts"
import { Checker, type Asking, type Checked } from "./Checker.ts"
import { Prompt, StepId, type Answer, type App, type Reason, type Step } from "./Step.ts"

export class StepsUnavailable extends Schema.TaggedError<
  StepsUnavailable,
  { readonly brand: unique symbol }
>()("StepsUnavailable", { cause: Schema.Defect() }) {}

const Decided = Schema.TaggedUnion({
  SignIn: {
    account: AccountId,
    acr: Schema.optionalKey(Schema.String),
    amr: Schema.optionalKey(Schema.Array(Schema.String)),
    asOf: Schema.optionalKey(Schema.Int),
  },
  Keep: {},
  Consent: { scopes: Schema.Array(Scope) },
  Deny: {},
})
type Decided = typeof Decided.Type

const State = Schema.Struct({
  step: StepId,
  checking: Schema.optionalKey(Schema.Struct({ prompt: Prompt, state: Schema.Json })),
  decided: Schema.optionalKey(Decided),
})
type State = typeof State.Type

type Next = Omit<State, "step">

type Common = {
  readonly id: StepId
  readonly app: App
  readonly expiresAt: Shown["expiresAt"]
  readonly uiLocales: ReadonlyArray<string>
}

type Named = { readonly name?: string }

export type Asked = {
  readonly visit: Visit
  readonly address: Option.Option<string>
  readonly agent: string
}

export type StepError = InteractionError | StepsUnavailable

const decodeBranding = Schema.decodeUnknownOption(
  Schema.Struct({
    logo_uri: Schema.optionalKey(WebUrl),
    policy_uri: Schema.optionalKey(WebUrl),
    tos_uri: Schema.optionalKey(WebUrl),
  }),
)

const appOf = ({ metadata, name }: Client): App =>
  Option.match(decodeBranding(metadata), {
    onNone: () => ({ name }),
    onSome: ({ logo_uri, policy_uri, tos_uri }) => ({
      name,
      ...(logo_uri ? { logo: logo_uri } : {}),
      ...(policy_uri ? { policy: policy_uri } : {}),
      ...(tos_uri ? { terms: tos_uri } : {}),
    }),
  })

const reasonOf = ({ question, request }: Shown): Reason => {
  if (request.prompts.includes("login")) return "prompt_login"
  if (question._tag !== "Login" || question.current === undefined) return "first"

  return request.maxAge === undefined ? "again" : "max_age"
}

const isScope = Schema.is(Scope)

const localesOf = ({ request }: Shown): ReadonlyArray<string> =>
  Array.filter((request.uiLocales ?? "").split(" "), (tag) => tag !== "")

const askingOf = ({ address, agent }: Asked, { client, request }: Shown): Asking => ({
  agent,
  app: client,
  loginHint: Option.fromUndefinedOr(request.loginHint),
  address,
})

const whoOf = ({ question }: Shown): AccountId | undefined => {
  if (question._tag === "Consent") return question.account

  return question.current
}

const NameClaims = Schema.Struct({
  name: Schema.optionalKey(Schema.String),
  preferred_username: Schema.optionalKey(Schema.String),
})

const decodeNames = Schema.decodeUnknownOption(NameClaims)

const nameIn = (claims: unknown): Named =>
  Option.match(decodeNames(claims), {
    onNone: () => ({}),
    onSome: ({ name, preferred_username }) => {
      const shown = name ?? preferred_username

      return shown === undefined ? {} : { name: shown }
    },
  })

const promptStep = (common: Common, shown: Shown, prompt: Prompt, named: Named): Step => {
  if (prompt._tag !== "SignIn") return { ...common, ...prompt }
  const again = shown.question._tag === "Login" ? shown.question.current : undefined
  const { loginHint } = shown.request

  return {
    ...common,
    ...prompt,
    reason: reasonOf(shown),
    ...(loginHint ? { loginHint } : {}),
    ...(again ? { again, ...named } : {}),
  }
}

const questionStep = (common: Common, shown: Shown, state: State, named: Named): Step => {
  const { question } = shown
  if (question._tag === "Consent")
    return {
      ...common,
      _tag: "Consent",
      account: question.account,
      ...named,
      scopes: shown.request.scopes,
      details: shown.details,
    }
  if (state.checking !== undefined) return promptStep(common, shown, state.checking.prompt, named)
  if (question._tag === "Account")
    return { ...common, _tag: "ChooseAccount", current: question.current, ...named }

  return { _tag: "Gone" }
}

const checkedNext = (result: Checked): Next =>
  result._tag === "Checked"
    ? { decided: { _tag: "SignIn", ...result.verified } }
    : { checking: { prompt: result.prompt, state: result.state } }

const isPassed = Schema.is(
  Schema.Union([InteractionGone, InteractionsUnavailable, StepsUnavailable]),
)

const isHeld = Schema.is(SignInHeld)

const settle = (error: unknown): StepError =>
  isPassed(error) ? error : new StepsUnavailable({ cause: error })

const settleFinish = (error: unknown): StepError | SignInHeld =>
  isHeld(error) ? error : settle(error)

export class StepFlow extends Context.Service<
  StepFlow,
  {
    readonly current: (asked: Asked) => Effect.Effect<Step, StepError>
    readonly answer: (asked: Asked, step: StepId, answer: Answer) => Effect.Effect<Step, StepError>
    readonly finish: (visit: Visit) => Effect.Effect<Reply, StepError | SignInHeld>
  }
>()("@effect-oidc/provider/steps/StepFlow") {
  static readonly layer = Layer.effect(
    StepFlow,
    Effect.gen(function* () {
      const { issuer } = yield* ProviderConfig
      const interactions = yield* Interactions
      const checker = yield* Checker
      const secrets = yield* Secrets
      const table = yield* Table.make("interaction-steps", State)
      const accounts = yield* AccountProvider

      const keyOf = (visit: Visit) => secrets.hash(visit.interaction)

      const save = Effect.fnUntraced(function* (visit: Visit, shown: Shown, next: Next) {
        const step = yield* secrets.mintId((text) => StepId.make(text))
        const key = yield* keyOf(visit)
        const saved: State = { ...next, step }
        yield* table.put(key, saved, { expiresAt: shown.expiresAt })

        return saved
      })

      const namedFor = Effect.fnUntraced(function* (shown: Shown) {
        const who = whoOf(shown)
        if (who === undefined) return {}
        const found = yield* accounts.find(who)

        return Option.match(found, {
          onNone: (): Named => ({}),
          onSome: ({ claims }) => nameIn(claims),
        })
      })

      const stepOf = (visit: Visit, shown: Shown, state: State, named: Named): Step => {
        if (state.decided !== undefined)
          return {
            _tag: "Continue",
            location: `${issuer}/interaction/${visit.interaction}/continue`,
          }
        const common: Common = {
          id: state.step,
          app: appOf(shown.client),
          expiresAt: shown.expiresAt,
          uiLocales: localesOf(shown),
        }

        return questionStep(common, shown, state, named)
      }

      const begin = Effect.fnUntraced(function* (asked: Asked, shown: Shown) {
        const prompt = yield* checker.begin(askingOf(asked, shown))

        return yield* save(asked.visit, shown, { checking: { prompt, state: null } })
      })

      const stateOf = Effect.fnUntraced(function* (asked: Asked, shown: Shown) {
        const key = yield* keyOf(asked.visit)
        const found = yield* table.find(key)
        if (Option.isSome(found)) return found.value
        if (shown.question._tag === "Login") return yield* begin(asked, shown)

        return yield* save(asked.visit, shown, {})
      })

      const check = Effect.fnUntraced(function* (
        asked: Asked,
        shown: Shown,
        state: State,
        given: Answer,
      ) {
        const prior = state.checking?.state ?? null
        const result = yield* checker.answer(askingOf(asked, shown), prior, given)

        return yield* save(asked.visit, shown, checkedNext(result))
      })

      const decide = (asked: Asked, shown: Shown, state: State, given: Answer) => {
        const { question } = shown
        if (given._tag === "Deny") return save(asked.visit, shown, { decided: { _tag: "Deny" } })
        if (question._tag === "Consent") return consentTo(asked, shown, state, given)
        if (given._tag === "KeepAccount" && question._tag === "Account")
          return save(asked.visit, shown, { decided: { _tag: "Keep" } })
        if (given._tag === "OtherAccount" || given._tag === "KeepAccount")
          return begin(asked, shown)
        if (given._tag === "Consent") return Effect.succeed(state)

        return check(asked, shown, state, given)
      }

      const consentTo = (asked: Asked, shown: Shown, state: State, given: Answer) =>
        given._tag === "Consent"
          ? save(asked.visit, shown, {
              decided: { _tag: "Consent", scopes: given.scopes.filter(isScope) },
            })
          : Effect.succeed(state)

      const current = Effect.fn("StepFlow.current")(function* (asked: Asked) {
        const shown = yield* interactions.show(asked.visit)
        const state = yield* stateOf(asked, shown)
        const named = yield* namedFor(shown)

        return stepOf(asked.visit, shown, state, named)
      }, Effect.mapError(settle))

      const answer = Effect.fn("StepFlow.answer")(function* (
        asked: Asked,
        step: StepId,
        given: Answer,
      ) {
        const shown = yield* interactions.show(asked.visit)
        const state = yield* stateOf(asked, shown)
        const named = yield* namedFor(shown)
        if (state.step !== step || state.decided !== undefined)
          return stepOf(asked.visit, shown, state, named)

        const next = yield* decide(asked, shown, state, given)

        return stepOf(asked.visit, shown, next, named)
      }, Effect.mapError(settle))

      const run = (visit: Visit, decided: Decided) => {
        if (decided._tag === "SignIn") return interactions.signIn(visit, decided)
        if (decided._tag === "Keep") return interactions.keepAccount(visit)
        if (decided._tag === "Consent") return interactions.consent(visit, decided.scopes)

        return interactions.deny(visit)
      }

      const finish = Effect.fn("StepFlow.finish")(function* (visit: Visit) {
        yield* interactions.show(visit)
        const key = yield* keyOf(visit)
        const found = yield* table.find(key)
        const decided = Option.flatMapNullishOr(found, (state) => state.decided)
        if (Option.isNone(decided)) return yield* new InteractionGone({})
        const won = yield* table.remove(key)
        if (!won) return yield* new InteractionGone({})

        return yield* run(visit, decided.value)
      }, Effect.mapError(settleFinish))

      return StepFlow.of({ current, answer, finish })
    }),
  )
}

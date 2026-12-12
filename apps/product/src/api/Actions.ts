import { Array, Context, Effect, Layer, Option, Schema, SchemaAST } from "effect"
import { Headers, HttpServerRequest, HttpServerResponse } from "effect/http"
import { RpcSerialization, RpcServer } from "effect/rpc"
import * as AccountHandlers from "./AccountHandlers.ts"
import * as AdminHandlers from "./AdminHandlers.ts"
import { NotAllowed, NotSignedIn, Refused, Unavailable } from "./Contract.ts"
import { ProductRpcs } from "./ProductRpcs.ts"
import * as Guards from "./Guards.ts"

const ID = "1"

const READING = /\.(?:apps|audit|get|keys|list|passkeys|previewClaims|sessions)$/

const JsonText = Schema.fromJsonString(Schema.Json)

const encodeJson = Schema.encodeEffect(JsonText)

const Failure = Schema.TaggedUnion({
  Fail: { error: Schema.Record(Schema.String, Schema.Json) },
  Die: {},
  Interrupt: {},
})

const Ending = Schema.TaggedUnion({
  Success: { value: Schema.optionalKey(Schema.Json) },
  Failure: { cause: Schema.Array(Failure) },
})

const isFailed = Ending.isAnyOf(["Failure"])

const Message = Schema.TaggedUnion({
  Exit: { exit: Ending },
  Chunk: {},
  Defect: {},
})

const isExit = Message.isAnyOf(["Exit"])

const RpcRequest = Schema.TaggedStruct("Request", {
  id: Schema.String,
  tag: Schema.String,
  payload: Schema.Json,
  headers: Schema.Array(Schema.Tuple([Schema.String, Schema.String])),
})

const decodeMessages = Schema.decodeEffect(Schema.fromJsonString(Schema.Array(Message)))

const decodeError = Schema.decodeUnknownOption(
  Schema.Union([NotAllowed, NotSignedIn, Refused, Unavailable]).pipe(Schema.toCodecJson),
)

const statuses: Readonly<Record<string, number>> = {
  BadInput: 400,
  NotAllowed: 403,
  NotSignedIn: 401,
  Refused: 400,
  Unavailable: 503,
}

export class ActionFailed extends Schema.TaggedError<
  ActionFailed,
  { readonly brand: unique symbol }
>()("ActionFailed", { code: Schema.String, reason: Schema.String }) {
  get status() {
    return statuses[this.code] ?? 500
  }
}

const ObjectSchema = Schema.StructWithRest(Schema.Struct({ type: Schema.Literal("object") }), [
  Schema.Record(Schema.String, Schema.Json),
])
type ObjectSchema = typeof ObjectSchema.Type

export type Action = {
  readonly tag: string
  readonly path: `/api/v1/${string}`
  readonly tool: string
  readonly isReading: boolean
  readonly takesInput: boolean
  readonly returnsNothing: boolean
  readonly input: ObjectSchema
  readonly accepts: (input: Schema.Json) => boolean
}

export const actionPath = (tag: string): `/api/v1/${string}` =>
  `/api/v1/${tag.replaceAll(".", "/")}`

export type AnyRpc = typeof ProductRpcs extends { readonly requests: ReadonlyMap<string, infer R> }
  ? R
  : never

const isWithoutInput = ({ payloadSchema }: AnyRpc): boolean => SchemaAST.isVoid(payloadSchema.ast)

const decodeObjectSchema = Schema.decodeUnknownSync(ObjectSchema)

const nothing: ObjectSchema = { type: "object", properties: {}, additionalProperties: false }

const inputOf = (rpc: AnyRpc): ObjectSchema => {
  if (isWithoutInput(rpc)) return nothing
  const { definitions, schema } = Schema.toJsonSchemaDocument(Schema.toCodecJson(rpc.payloadSchema))

  return decodeObjectSchema({ ...schema, $defs: definitions })
}

const acceptsFor = (rpc: AnyRpc) => {
  if (isWithoutInput(rpc)) return () => true
  const decode = Schema.decodeUnknownOption(Schema.toCodecJson(rpc.payloadSchema))

  return (input: Schema.Json): boolean => Option.isSome(decode(input))
}

const actionFor = (rpc: AnyRpc): Action => ({
  tag: rpc._tag,
  path: actionPath(rpc._tag),
  tool: rpc._tag.replaceAll(".", "_"),
  isReading: READING.test(rpc._tag),
  takesInput: !isWithoutInput(rpc),
  returnsNothing: SchemaAST.isVoid(rpc.successSchema.ast),
  input: inputOf(rpc),
  accepts: acceptsFor(rpc),
})

const rpcs = Array.fromIterable(ProductRpcs.requests.values())

export const actions: ReadonlyArray<Action> = rpcs.map(actionFor)

const unexpected = new ActionFailed({ code: "Unavailable", reason: "try again in a moment" })

type Answered = NotAllowed | NotSignedIn | Refused | Unavailable

const undecoded = (): Option.Option<Answered> => Option.none()

const errorIn = Failure.match({
  Fail: ({ error }) => decodeError(error),
  Die: undecoded,
  Interrupt: undecoded,
})

const isNotSignedIn = Schema.is(NotSignedIn)

const isUnavailable = Schema.is(Unavailable)

const reasonOf = (error: Answered): string =>
  isNotSignedIn(error) ? "sign in, or send an API key" : error.message

const failureOf = (cause: ReadonlyArray<typeof Failure.Type>): ActionFailed =>
  Option.match(Array.head(Array.getSomes(cause.map(errorIn))), {
    onNone: () => unexpected,
    onSome: (error) =>
      isUnavailable(error)
        ? unexpected
        : new ActionFailed({ code: error._tag, reason: reasonOf(error) }),
  })

export class Actions extends Context.Service<
  Actions,
  {
    readonly run: (
      action: Action,
      input: Schema.Json,
      headers: Headers.Headers,
    ) => Effect.Effect<Schema.Json, ActionFailed>
  }
>()("@effect-oidc/product/Actions") {
  static readonly layer = Layer.effect(
    Actions,
    Effect.gen(function* () {
      const answer = yield* RpcServer.toHttpEffect(ProductRpcs)

      const ask = Effect.fnUntraced(function* (body: string, headers: Headers.Headers) {
        const request = HttpServerRequest.fromWeb(
          new Request("http://inside/", {
            method: "POST",
            body,
            headers: { ...headers, "content-type": "application/json" },
          }),
        )
        const response = yield* Effect.provideService(
          answer,
          HttpServerRequest.HttpServerRequest,
          request,
        )

        return yield* Effect.tryPromise({
          try: () => HttpServerResponse.toWeb(response).text(),
          catch: () => unexpected,
        })
      }, Effect.scoped)

      const run = Effect.fn("Actions.run")(
        function* (
          { accepts, tag, takesInput }: Action,
          input: Schema.Json,
          headers: Headers.Headers,
        ) {
          if (!accepts(input))
            return yield* new ActionFailed({ code: "BadInput", reason: "check what was sent" })

          const payload = takesInput ? input : null
          const message = RpcRequest.make({ id: ID, tag, payload, headers: [] })
          const body = yield* encodeJson(message)
          const text = yield* ask(body, Headers.remove(headers, "content-length"))
          const messages = yield* decodeMessages(text)
          const exit = Array.findFirst(messages, isExit)
          if (Option.isNone(exit)) return yield* unexpected

          const ended = exit.value.exit
          if (isFailed(ended)) return yield* failureOf(ended.cause)

          return ended.value ?? null
        },
        Effect.catchTag("SchemaError", (error) =>
          Effect.andThen(Effect.logError(error), Effect.fail(unexpected)),
        ),
      )

      return Actions.of({ run })
    }),
  ).pipe(
    Layer.provide([AccountHandlers.layer, AdminHandlers.layer]),
    Layer.provide([Guards.layerSignedIn, Guards.layerAdmins]),
    Layer.provide(RpcSerialization.layerJson),
  )
}

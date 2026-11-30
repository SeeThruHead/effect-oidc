import { Context, Effect, Layer, Option, Schema } from "effect"
import { McpProtocol, McpSchema, McpServer } from "effect/ai"
import { Headers, HttpServerRequest } from "effect/http"
import { Settings } from "../app/Settings.ts"
import { Actions, actions, type Action } from "./Actions.ts"

const PATH = "/api/mcp"

const VERSION = "0.0.0"

const handingOutSecrets = ["clients.create", "clients.newSecret", "me.createKey", "users.link"]

export const toolActions: ReadonlyArray<Action> = actions.filter(
  ({ tag }) => !handingOutSecrets.includes(tag),
)

const encodeJson = Schema.encodeEffect(Schema.fromJsonString(Schema.Json))

const keyOnly = (headers: Headers.Headers): Headers.Headers =>
  Headers.fromInput({ authorization: headers["authorization"] ?? "" })

const currentHeaders = Effect.map(
  Effect.serviceOption(HttpServerRequest.HttpServerRequest),
  Option.match({
    onNone: () => Headers.empty,
    onSome: ({ headers }) => keyOnly(headers),
  }),
)

const answered = (text: string, isError: boolean) =>
  new McpSchema.CallToolResult({ isError, content: [{ type: "text", text }] })

const Tools = Layer.effectDiscard(
  Effect.gen(function* () {
    const { run } = yield* Actions
    const server = yield* McpServer.McpServer

    const call = Effect.fnUntraced(function* (action: Action, input: Schema.Json) {
      const headers = yield* currentHeaders
      const value = yield* run(action, input, headers)
      const text = yield* Effect.orDie(encodeJson(value))

      return answered(text, false)
    })

    yield* Effect.forEach(
      toolActions,
      (action) =>
        server.addTool({
          tool: new McpSchema.Tool({
            name: action.tool,
            inputSchema: action.input,
            annotations: { readOnlyHint: action.isReading, destructiveHint: !action.isReading },
          }),
          annotations: Context.empty(),
          handle: (input) =>
            Effect.catchTag(call(action, input ?? {}), "ActionFailed", ({ reason }) =>
              Effect.succeed(answered(reason, true)),
            ),
        }),
      { discard: true },
    )
  }),
)

const Server = McpServer.layerHttp({
  name: "effect-oidc-product",
  version: VERSION,
  path: PATH,
  protocols: [McpProtocol.v2025_11_25, McpProtocol.v2025_06_18],
  registrations: Tools,
})

export const layer = Layer.unwrap(Effect.map(Settings, ({ mcp }) => (mcp ? Server : Layer.empty)))

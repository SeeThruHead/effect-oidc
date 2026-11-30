import { Array, Schema } from "effect"
import { HttpApi, HttpApiEndpoint, HttpApiGroup, HttpApiSchema, OpenApi } from "effect/http-api"
import { actionPath, type AnyRpc } from "./Actions.ts"
import { ProductRpcs } from "./ProductRpcs.ts"

export const Problem = Schema.Struct({ error: Schema.String, reason: Schema.String })

const problems = [400, 401, 403, 503].map((status) => Problem.pipe(HttpApiSchema.status(status)))

const endpointFor = (rpc: AnyRpc) =>
  HttpApiEndpoint.post(rpc._tag, actionPath(rpc._tag), {
    payload: rpc.payloadSchema,
    success: rpc.successSchema,
    error: problems,
  })

const [first, ...rest] = Array.fromIterable(ProductRpcs.requests.values()).map(endpointFor)

const empty = HttpApiGroup.make("actions")

const group =
  first === undefined ? empty : rest.reduce((all, each) => all.add(each), empty.add(first))

export const document = OpenApi.fromApi(
  HttpApi.make("product")
    .add(group)
    .annotateMerge(
      OpenApi.annotations({
        title: "Actions",
        description:
          "Every action a person or an admin can take. Send an API key as a bearer token. The account page makes keys.",
      }),
    ),
)

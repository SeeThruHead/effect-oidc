import { make } from "../web/handler.ts"

const { handler } = make()

export default { fetch: (request: Request): Promise<Response> => handler(request) }

import { make } from "./handler.ts"

const { handler } = make()

Bun.serve({ port: 3000, fetch: (request) => handler(request) })

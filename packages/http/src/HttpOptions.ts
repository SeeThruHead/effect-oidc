import { Context } from "effect"
import type * as BrowserCookies from "./BrowserCookies.ts"
import type * as Replies from "./Replies.ts"

export class HttpOptions extends Context.Service<
  HttpOptions,
  Replies.Pages & BrowserCookies.Options
>()("@effect-oidc/http/HttpOptions") {}

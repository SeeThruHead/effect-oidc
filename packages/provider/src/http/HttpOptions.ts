import { Context } from "effect"
import type * as BrowserCookies from "./BrowserCookies.ts"
import type * as Replies from "./Replies.ts"

export type CertificateHeader = { readonly certificateHeader?: string }

export class HttpOptions extends Context.Service<
  HttpOptions,
  Replies.Pages & BrowserCookies.Options & CertificateHeader
>()("@effect-oidc/provider/http/HttpOptions") {}

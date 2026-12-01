import type * as A from "../account/Claims.ts"
import type * as B from "../internal/Words.ts"
import type * as C from "../device/Devices.ts"
import type * as D from "../../device/Devices.ts"
import type * as E from "../device/internal/Codes.ts"
import type * as F from "../account/internal/Names.ts"
import type * as G from "../testing/Samples.ts"
import type * as H from "effect/http"
import type * as I from "effect/jose"
import type * as J from "@effect/platform-bun"
import type * as K from "@effect-oidc/ber/Ber"

export type All = [A.A, B.A, C.A, D.A, E.A, F.A, G.A, H.HttpClient.HttpClient, I.Jwk.PublicJwk, J.BunCrypto, K.A]

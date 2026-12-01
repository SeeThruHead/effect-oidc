import { Context, Effect, Layer, Schema } from "effect"

export class CertificateUnreadable extends Schema.TaggedError<
  CertificateUnreadable,
  { readonly brand: unique symbol }
>()("CertificateUnreadable", { cause: Schema.Defect() }) {}

export type AlternativeName = {
  readonly kind: "dns" | "email" | "ip" | "uri"
  readonly value: string
}

export type Certificate = {
  readonly subject: string
  readonly alternativeNames: ReadonlyArray<AlternativeName>
}

export class Certificates extends Context.Service<
  Certificates,
  { readonly read: (der: Uint8Array) => Effect.Effect<Certificate, CertificateUnreadable> }
>()("@effect-oidc/provider/client-certificates/Certificates") {
  static readonly layer = <E>(read: (der: Uint8Array) => Effect.Effect<Certificate, E>) =>
    Layer.succeed(Certificates, {
      read: (der) => Effect.mapError(read(der), (cause) => new CertificateUnreadable({ cause })),
    })
}

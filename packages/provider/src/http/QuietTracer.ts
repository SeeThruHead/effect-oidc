import { Cause, Effect, Exit, Layer, Predicate, Record, Schema, Tracer } from "effect"

const ALLOWED: ReadonlySet<string> = new Set([
  "http.request.method",
  "http.response.status_code",
  "http.route",
  "url.path",
  "url.scheme",
  "server.address",
  "server.port",
  "error.type",
  "client",
  "outbox",
  "attempts",
  "step",
  "records.removed",
])

export class SpanFailed extends Schema.TaggedError<SpanFailed, { readonly brand: unique symbol }>()(
  "SpanFailed",
  { error: Schema.String },
) {
  override get message() {
    return this.error
  }
}

const isWritten = (kind: Tracer.SpanKind, key: string): boolean => {
  if (kind === "client" && key === "url.path") return false

  return ALLOWED.has(key)
}

const nameOf = (error: unknown): string =>
  Predicate.hasProperty(error, "_tag") && Predicate.isString(error._tag) ? error._tag : "Unknown"

const reasonOf = (cause: Cause.Cause<unknown>): string => {
  const [reason] = cause.reasons
  if (reason === undefined) return "Unknown"

  return Cause.isFailReason(reason) ? nameOf(reason.error) : reason._tag
}

const quietly = (exit: Exit.Exit<unknown, unknown>): Exit.Exit<unknown, unknown> =>
  Exit.isFailure(exit) && !Cause.hasInterruptsOnly(exit.cause)
    ? Exit.fail(new SpanFailed({ error: reasonOf(exit.cause) }))
    : exit

class QuietSpan implements Tracer.Span {
  readonly _tag = "Span"
  readonly inner: Tracer.Span

  constructor(inner: Tracer.Span) {
    this.inner = inner
  }

  get name() {
    return this.inner.name
  }

  get spanId() {
    return this.inner.spanId
  }

  get traceId() {
    return this.inner.traceId
  }

  get parent() {
    return this.inner.parent
  }

  get annotations() {
    return this.inner.annotations
  }

  get status() {
    return this.inner.status
  }

  get attributes() {
    return this.inner.attributes
  }

  get links() {
    return this.inner.links
  }

  get sampled() {
    return this.inner.sampled
  }

  get kind() {
    return this.inner.kind
  }

  end(endTime: bigint, exit: Exit.Exit<unknown, unknown>): void {
    this.inner.end(endTime, quietly(exit))
  }

  attribute(key: string, value: unknown): void {
    if (isWritten(this.kind, key)) this.inner.attribute(key, value)
  }

  event(
    name: string,
    startTime: bigint,
    attributes: { readonly [key: string]: unknown } = {},
  ): void {
    this.inner.event(
      name,
      startTime,
      Record.filter(attributes, (_, key) => isWritten(this.kind, key)),
    )
  }

  addLinks(links: ReadonlyArray<Tracer.SpanLink>): void {
    this.inner.addLinks(links.map(({ span }) => ({ span, attributes: {} })))
  }
}

export const quiet = (inner: Tracer.Tracer): Tracer.Tracer =>
  Tracer.make({
    span: (options) => new QuietSpan(inner.span({ ...options, links: [] })),
    context: inner.context,
  })

export const layer = Layer.effect(Tracer.Tracer, Effect.map(Tracer.Tracer, quiet))

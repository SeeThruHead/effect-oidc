import { BunServices } from "@effect/platform-bun"
import { Context, Effect, FileSystem, Layer } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"

const SELF_SIGNED =
  "req -x509 -nodes -days 2 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout key -out cert"

export class Authority extends Context.Service<
  Authority,
  { readonly cert: string; readonly key: string }
>()("@effect-oidc/x509/testing/Authority") {
  static readonly layerFor = (name: string) =>
    Layer.effect(
      Authority,
      Effect.gen(function* () {
        const files = yield* FileSystem.FileSystem
        const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
        const cwd = yield* files.makeTempDirectoryScoped()
        const asked = ["-subj", `/CN=${name}`, "-addext", `subjectAltName=DNS:${name}`]
        yield* spawner.string(
          ChildProcess.make("openssl", [...SELF_SIGNED.split(" "), ...asked], { cwd }),
        )

        return Authority.of({
          cert: yield* files.readFileString(`${cwd}/cert`),
          key: yield* files.readFileString(`${cwd}/key`),
        })
      }),
    ).pipe(Layer.provide(BunServices.layer))
}

import { Layer } from "effect"
import { AccountProvider } from "../account/AccountProvider.ts"
import { Subjects } from "../account/Subjects.ts"
import type { Client } from "../client/Client.ts"
import { ClientRegistry } from "../client/ClientRegistry.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { Features } from "../feature/Features.ts"
import { KeyStore } from "../keys/KeyStore.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Failing from "./Failing.ts"
import { ada, clientWith, issuer } from "./Samples.ts"

export type Options = Partial<Parameters<typeof ProviderConfig.layer>[0]> & {
  readonly clients?: ReadonlyArray<Client>
  readonly algorithms?: Parameters<typeof KeyStore.layerGenerated>[0]
}

export const layer = ({
  algorithms = ["ES256"],
  clients = [clientWith()],
  ...config
}: Options = {}) =>
  Layer.mergeAll(
    ProviderConfig.layer({ issuer, ...config }),
    Failing.clients(ClientRegistry.layerStatic(clients)),
    Failing.accounts(AccountProvider.layerStatic([ada])),
    KeyStore.layerGenerated(algorithms),
    Subjects.layerPublic,
    Features.layer,
    Secrets.layer,
  ).pipe(Layer.provideMerge(Failing.records), Layer.provideMerge(Failing.Faults.layer))

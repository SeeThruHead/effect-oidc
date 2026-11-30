import { AccountRpcs, AdminRpcs } from "./Contract.ts"

export class ProductRpcs extends AccountRpcs.merge(AdminRpcs) {}

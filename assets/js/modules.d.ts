declare module "phoenix"
declare module "phoenix_html"
declare module "phoenix-colocated/busybody" {
  import type {HooksOptions} from "phoenix_live_view"
  export const hooks: HooksOptions
}

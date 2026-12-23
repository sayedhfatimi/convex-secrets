import type { ComponentApi } from "../component/_generated/component.js";

/** An app's handle on the secrets component. */
export class Secrets {
  constructor(
    public component: ComponentApi,
    public options: Record<string, unknown>,
  ) {}
}

// Compile-time check that the generated types are usable the way web/ui-kit
// will use them (issue #9). Type-checked by `make lint` with tsc --noEmit;
// never bundled.
import type { admin, portal } from "../src/index.ts";
import { createPortalClient } from "../src/index.ts";

type LaunchResult = portal.components["schemas"]["LaunchResult"];
type LaunchResponse =
  portal.paths["/applications/{id}:launch"]["post"]["responses"][200]["content"]["application/json"];

export function websocketURL(result: LaunchResponse): string | undefined {
  const typed: LaunchResult = result;
  return typed.kind === "remote" ? typed.remote?.websocket_url : undefined;
}

type Policy = admin.components["schemas"]["Policy"];

export function policyName(policy: Policy): string {
  return policy.name;
}

export async function launch(id: string): Promise<string | undefined> {
  const portal = createPortalClient({
    baseUrl: "https://portal.example.com/api/portal/v1",
    headers: { "X-Zeroray-CSRF": "token" },
  });
  const { data } = await portal.POST("/applications/{id}:launch", {
    params: { path: { id } },
    body: { recording_notice_acknowledged: false },
  });
  return data?.kind === "remote" ? data.remote?.websocket_url : data?.url;
}

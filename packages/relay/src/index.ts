import { RELAY_SERVICE_NAME, RELAY_VERSION } from "./protocol";
import { buildCorsHeaders, Env, FlowBeamRelayDO, jsonResponse } from "./relay-do";

export { FlowBeamRelayDO };
export type { Env };

const SHARD_NAME_PATTERN = /^[A-Za-z0-9_-]{1,32}$/;

function resolveRelayShardName(request: Request, url: URL): string {
  const rawShard =
    url.searchParams.get("shard") ?? request.headers.get("x-flowbeam-shard") ?? "default";
  const trimmed = rawShard.trim();
  return SHARD_NAME_PATTERN.test(trimmed) ? trimmed : "default";
}

function isSupportedRelayRoute(method: string, pathname: string): boolean {
  if ((method === "GET" || method === "POST" || method === "DELETE") && pathname === "/v1/sessions") {
    return true;
  }
  if (method === "DELETE" && pathname.startsWith("/v1/sessions/")) return true;
  if (method === "GET" && pathname === "/v1/ws") return true;
  if (method === "GET" && pathname === "/v1/status") return true;
  if (method === "POST" && pathname === "/v1/intents") return true;
  if ((method === "PUT" || method === "GET") && pathname.startsWith("/v1/assets/")) return true;
  if (pathname === "/mcp") return true;
  return false;
}

export default {
  async fetch(request: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: buildCorsHeaders(request, env) });
    }

    const url = new URL(request.url);
    const pathname = url.pathname;

    try {
      if (request.method === "GET" && pathname === "/health") {
        return jsonResponse(
          request,
          {
            ok: true,
            service: RELAY_SERVICE_NAME,
            version: RELAY_VERSION,
          },
          200,
          undefined,
          env
        );
      }

      if (!isSupportedRelayRoute(request.method, pathname)) {
        return jsonResponse(request, { ok: false, error: "Not found." }, 404, undefined, env);
      }

      const shardName = resolveRelayShardName(request, url);
      const stub = env.RELAY_DO.getByName(shardName);
      return await stub.fetch(request);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unhandled edge exception";
      console.error(
        JSON.stringify({
          level: "error",
          service: RELAY_SERVICE_NAME,
          event: "worker_fetch_exception",
          path: pathname,
          error: message,
        })
      );
      return jsonResponse(
        request,
        { ok: false, error: "Internal relay error." },
        500,
        undefined,
        env
      );
    }
  },
} satisfies ExportedHandler<Env>;

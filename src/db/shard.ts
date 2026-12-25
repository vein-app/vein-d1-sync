import type { Env, SyncPrincipal } from "../types";

function collectOfficialShards(env: Env): D1Database[] {
  const candidates = [
    env.DB_SHARD_0,
    env.DB_SHARD_1,
    env.DB_SHARD_2,
    env.DB_SHARD_3,
    env.DB_SHARD_4,
    env.DB_SHARD_5,
    env.DB_SHARD_6,
    env.DB_SHARD_7,
  ];
  const shards = candidates.filter((db): db is D1Database => Boolean(db));
  if (shards.length > 0) return shards;
  if (env.DB) return [env.DB];
  return [];
}

/** Resolves the static D1 binding for either BYOD single-tenant or official sharded multi-tenant mode. */
export function resolveDatabase(env: Env, principal: SyncPrincipal): D1Database {
  if (principal.mode === "byod") {
    if (!env.DB) {
      throw new Error("D1 binding DB is not configured.");
    }
    return env.DB;
  }
  const shards = collectOfficialShards(env);
  if (shards.length === 0) {
    throw new Error("No official D1 shard bindings are configured.");
  }
  const prefixHex = principal.userHash.slice(0, 8);
  const bucket = parseInt(prefixHex, 16) % shards.length;
  return shards[bucket];
}

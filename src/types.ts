import type { JSONWebKeySet } from "jose";
import type { SyncHub } from "./sync-hub";

export type SyncMode = "byod" | "official";

export interface Env {
  SYNC_MODE?: string;
  AUTH_JWT_ISSUER?: string;
  AUTH_JWKS_URL?: string;
  SYNC_PUBLIC_ORIGIN?: string;
  OWNER_USER_ID?: string;

  // Optional Durable Object namespace for real-time WebSocket sync pokes
  SYNC_HUB?: DurableObjectNamespace<SyncHub>;

  // BYOD single D1 binding
  DB?: D1Database;

  // Official static D1 shard bindings (DB_SHARD_0 .. DB_SHARD_7)
  DB_SHARD_0?: D1Database;
  DB_SHARD_1?: D1Database;
  DB_SHARD_2?: D1Database;
  DB_SHARD_3?: D1Database;
  DB_SHARD_4?: D1Database;
  DB_SHARD_5?: D1Database;
  DB_SHARD_6?: D1Database;
  DB_SHARD_7?: D1Database;

  // Optional R2 bucket binding (used for r2_binding or confirm HEAD checks)
  BLOBS?: R2Bucket;

  // Optional S3 presign credentials for zero-proxy R2 transfers (r2_presigned)
  R2_ACCOUNT_ID?: string;
  R2_BUCKET_NAME?: string;
  R2_ACCESS_KEY_ID?: string;
  R2_SECRET_ACCESS_KEY?: string;

  // Optional per-user quota in bytes for official private R2 storage
  MAX_USER_STORAGE_BYTES?: string;

  // Test-only local JWKS injection (never configured in wrangler.toml)
  TEST_LOCAL_JWKS?: JSONWebKeySet;
}

export interface SyncPrincipal {
  userId: string;
  userHash: string;
  mode: SyncMode;
  audience: string;
}

export interface AppVariables {
  principal: SyncPrincipal;
  workspaceId: string;
  deviceId: string;
}

export interface AppBindings {
  Bindings: Env;
  Variables: AppVariables;
}

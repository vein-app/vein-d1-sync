import {
  ALLOWED_ENTITY_TYPES,
  BLOB_STORE_CAPABILITIES,
  ENTITY_ID_PATTERN,
  MAX_INLINE_BLOB_BYTES,
  MAX_MUTATION_PAYLOAD_BYTES,
  MAX_R2_BLOB_BYTES,
  MUTATION_ID_PATTERN,
  SHA256_HEX_PATTERN,
  STORAGE_MODES,
  SYNC_SCHEMA_VERSION,
  type BlobStoreCapability,
  type StorageMode,
} from "../constants";
import type { Env } from "../types";

export interface WorkspaceRow {
  schema_version: number;
  latest_seq: number;
  min_valid_seq: number;
}

export interface SyncEntityRow {
  entity_type: string;
  entity_id: string;
  revision: number;
  sync_seq: number;
  deleted_at: number | null;
  required_resources_json: string;
  payload_json: string;
  origin_device_id: string;
  updated_at: number;
}

export interface PullChange {
  entity_type: string;
  entity_id: string;
  revision: number;
  sync_seq: number;
  deleted_at: number | null;
  required_resources: string[];
  payload_json: string;
  origin_device_id: string;
  updated_at: number;
}

export interface SyncResourceRow {
  resource_id: string;
  byte_size: number;
  storage_mode: StorageMode;
  object_key: string;
  registered_at: number;
}

export interface PushMutationInput {
  mutation_id: string;
  entity_type: string;
  entity_id: string;
  op: "upsert" | "delete";
  base_revision: number;
  deleted_at: number | null;
  required_resources: string[];
  payload_json: string;
  client_updated_at: number;
}

export interface PushMutationResult {
  mutation_id: string;
  status: "applied" | "conflict";
  entity_type: string;
  entity_id: string;
  committed_revision?: number;
  server_record?: {
    entity_type: string;
    entity_id: string;
    revision: number;
    deleted_at: number | null;
    required_resources: string[];
    payload_json: string;
    origin_device_id: string;
    updated_at: number;
  } | null;
}

export function resolveBlobStoreCapability(env: Env): BlobStoreCapability {
  if (
    env.BLOBS &&
    env.R2_ACCOUNT_ID?.trim() &&
    env.R2_BUCKET_NAME?.trim() &&
    env.R2_ACCESS_KEY_ID?.trim() &&
    env.R2_SECRET_ACCESS_KEY?.trim()
  ) {
    return BLOB_STORE_CAPABILITIES.r2Presigned;
  }
  if (env.BLOBS) {
    return BLOB_STORE_CAPABILITIES.r2Binding;
  }
  return BLOB_STORE_CAPABILITIES.d1InlineBounded;
}

export async function verifyByodOwner(
  db: D1Database,
  userId: string,
  nowMs: number,
  allowClaim: boolean,
): Promise<boolean> {
  if (allowClaim) {
    await db
      .prepare(
        `INSERT INTO sync_owner (singleton, owner_user_id, claimed_at)
         VALUES (1, ?, ?)
         ON CONFLICT(singleton) DO NOTHING`,
      )
      .bind(userId, nowMs)
      .run();
  }
  const row = await db
    .prepare(`SELECT owner_user_id FROM sync_owner WHERE singleton = 1`)
    .first<{ owner_user_id: string }>();
  return row?.owner_user_id === userId;
}

export async function ensureWorkspace(
  db: D1Database,
  userId: string,
  workspaceId: string,
  nowMs: number,
): Promise<WorkspaceRow> {
  const results = await db.batch([
    db
      .prepare(
        `INSERT OR IGNORE INTO sync_workspaces (
          user_id, workspace_id, schema_version, latest_seq, min_valid_seq, created_at, updated_at
        ) VALUES (?1, ?2, ?3, 0, 0, ?4, ?4)`,
      )
      .bind(userId, workspaceId, SYNC_SCHEMA_VERSION, nowMs),
    db
      .prepare(
        `SELECT schema_version, latest_seq, min_valid_seq
         FROM sync_workspaces
         WHERE user_id = ?1 AND workspace_id = ?2`,
      )
      .bind(userId, workspaceId),
  ]);
  const rows = (results[1].results ?? []) as WorkspaceRow[];
  if (rows.length === 0) {
    throw new Error("Failed to initialize sync workspace metadata.");
  }
  return rows[0];
}

function parseRequiredResources(raw: string): string[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  const unique = new Set<string>();
  for (const item of parsed) {
    if (typeof item === "string" && SHA256_HEX_PATTERN.test(item)) {
      unique.add(item);
    }
  }
  return [...unique];
}

export async function readResourceDescriptors(
  db: D1Database,
  userId: string,
  workspaceId: string,
  resourceIds: string[],
): Promise<Map<string, SyncResourceRow>> {
  const result = new Map<string, SyncResourceRow>();
  if (resourceIds.length === 0) return result;
  const unique = [...new Set(resourceIds)].filter((id) =>
    SHA256_HEX_PATTERN.test(id),
  );
  // Batch in chunks of 80 to stay well within SQLite's bind parameter limit.
  const chunkSize = 80;
  for (let i = 0; i < unique.length; i += chunkSize) {
    const chunk = unique.slice(i, i + chunkSize);
    const placeholders = chunk.map((_, idx) => `?${idx + 3}`).join(", ");
    const stmt = db
      .prepare(
        `SELECT resource_id, byte_size, storage_mode, object_key, registered_at
         FROM sync_resources
         WHERE user_id = ?1 AND workspace_id = ?2 AND resource_id IN (${placeholders})`,
      )
      .bind(userId, workspaceId, ...chunk);
    const response = await stmt.all<SyncResourceRow>();
    for (const row of response.results ?? []) {
      result.set(row.resource_id, row);
    }
  }
  return result;
}

export interface SerializedResourceDescriptor {
  resource_id: string;
  byte_size: number;
  storage_mode: StorageMode;
  object_key: string;
}

export function serializeResourceDescriptors(
  resourceMap: Map<string, SyncResourceRow>,
): Record<string, SerializedResourceDescriptor> {
  const resources: Record<string, SerializedResourceDescriptor> = {};
  for (const [id, row] of resourceMap.entries()) {
    resources[id] = {
      resource_id: row.resource_id,
      byte_size: row.byte_size,
      storage_mode: row.storage_mode,
      object_key: row.object_key,
    };
  }
  return resources;
}

export type PullOutcome =
  | { kind: "schema_mismatch"; actualSchemaVersion: number }
  | { kind: "cursor_expired"; minValidSeq: number; latestSeq: number }
  | {
      kind: "ok";
      changes: PullChange[];
      resources: Record<string, SerializedResourceDescriptor>;
      nextCursor: number;
      hasMore: boolean;
      latestSeq: number;
    };

export async function pullChanges(
  db: D1Database,
  userId: string,
  workspaceId: string,
  cursor: number,
  limit: number,
  nowMs: number,
): Promise<PullOutcome> {
  const results = await db.batch([
    db
      .prepare(
        `INSERT OR IGNORE INTO sync_workspaces (
          user_id, workspace_id, schema_version, latest_seq, min_valid_seq, created_at, updated_at
        ) VALUES (?1, ?2, ?3, 0, 0, ?4, ?4)`,
      )
      .bind(userId, workspaceId, SYNC_SCHEMA_VERSION, nowMs),
    db
      .prepare(
        `SELECT schema_version, latest_seq, min_valid_seq
         FROM sync_workspaces
         WHERE user_id = ?1 AND workspace_id = ?2`,
      )
      .bind(userId, workspaceId),
    db
      .prepare(
        `SELECT
          entity_type, entity_id, revision, sync_seq, deleted_at,
          required_resources_json, payload_json, origin_device_id, updated_at
         FROM sync_entities
         WHERE user_id = ?1 AND workspace_id = ?2 AND sync_seq > ?3
         ORDER BY sync_seq ASC
         LIMIT ?4`,
      )
      .bind(userId, workspaceId, cursor, limit + 1),
  ]);

  const workspace = ((results[1].results ?? []) as WorkspaceRow[])[0];
  if (!workspace) {
    throw new Error("Workspace row missing after ensure.");
  }
  if (workspace.schema_version !== SYNC_SCHEMA_VERSION) {
    return {
      kind: "schema_mismatch",
      actualSchemaVersion: workspace.schema_version,
    };
  }
  if (cursor > 0 && cursor < workspace.min_valid_seq) {
    return {
      kind: "cursor_expired",
      minValidSeq: workspace.min_valid_seq,
      latestSeq: workspace.latest_seq,
    };
  }

  const fetched = (results[2].results ?? []) as SyncEntityRow[];
  const hasMore = fetched.length > limit;
  const rawChanges = hasMore ? fetched.slice(0, limit) : fetched;
  const changes: PullChange[] = rawChanges.map((row) => ({
    entity_type: row.entity_type,
    entity_id: row.entity_id,
    revision: row.revision,
    sync_seq: row.sync_seq,
    deleted_at: row.deleted_at,
    required_resources: parseRequiredResources(row.required_resources_json),
    payload_json: row.payload_json,
    origin_device_id: row.origin_device_id,
    updated_at: row.updated_at,
  }));
  const nextCursor =
    changes.length > 0
      ? changes[changes.length - 1].sync_seq
      : Math.max(cursor, workspace.latest_seq);

  const referencedSet = new Set<string>();
  for (const change of changes) {
    if (change.deleted_at !== null) continue;
    for (const resourceId of change.required_resources) {
      referencedSet.add(resourceId);
    }
  }
  const resourceMap = await readResourceDescriptors(
    db,
    userId,
    workspaceId,
    [...referencedSet],
  );
  const resources = serializeResourceDescriptors(resourceMap);

  return {
    kind: "ok",
    changes,
    resources,
    nextCursor,
    hasMore,
    latestSeq: workspace.latest_seq,
  };
}

export async function pushSingleMutation(
  db: D1Database,
  userId: string,
  workspaceId: string,
  deviceId: string,
  mutation: PushMutationInput,
  nowMs: number,
): Promise<PushMutationResult> {
  const effectiveUpdatedAt =
    mutation.client_updated_at > 0 ? mutation.client_updated_at : nowMs;
  const effectiveDeletedAt =
    mutation.op === "delete"
      ? (mutation.deleted_at ?? effectiveUpdatedAt)
      : mutation.deleted_at;

  const requiredResourcesJson = JSON.stringify(mutation.required_resources);
  const conditionalWrite =
    mutation.base_revision === 0
      ? db
          .prepare(
            `INSERT OR IGNORE INTO sync_entities (
              user_id, workspace_id, entity_type, entity_id,
              revision, sync_seq, deleted_at, required_resources_json, payload_json,
              origin_device_id, last_mutation_id, updated_at
            )
            SELECT
              ?1, ?2, ?3, ?4,
              1,
              (SELECT latest_seq FROM sync_workspaces WHERE user_id = ?1 AND workspace_id = ?2),
              ?5, ?6, ?7, ?8, ?9, ?10
            WHERE NOT EXISTS (
              SELECT 1 FROM sync_mutations
              WHERE user_id = ?1 AND workspace_id = ?2 AND mutation_id = ?9
            )`,
          )
          .bind(
            userId,
            workspaceId,
            mutation.entity_type,
            mutation.entity_id,
            effectiveDeletedAt,
            requiredResourcesJson,
            mutation.payload_json,
            deviceId,
            mutation.mutation_id,
            effectiveUpdatedAt,
          )
      : db
          .prepare(
            `UPDATE sync_entities
             SET
               revision = revision + 1,
               sync_seq = (SELECT latest_seq FROM sync_workspaces WHERE user_id = ?1 AND workspace_id = ?2),
               deleted_at = ?5,
               required_resources_json = ?6,
               payload_json = ?7,
               origin_device_id = ?8,
               last_mutation_id = ?9,
               updated_at = ?10
             WHERE
               user_id = ?1
               AND workspace_id = ?2
               AND entity_type = ?3
               AND entity_id = ?4
               AND revision = ?11
               AND NOT EXISTS (
                 SELECT 1 FROM sync_mutations
                 WHERE user_id = ?1 AND workspace_id = ?2 AND mutation_id = ?9
               )`,
          )
          .bind(
            userId,
            workspaceId,
            mutation.entity_type,
            mutation.entity_id,
            effectiveDeletedAt,
            requiredResourcesJson,
            mutation.payload_json,
            deviceId,
            mutation.mutation_id,
            effectiveUpdatedAt,
            mutation.base_revision,
          );

  const batchResults = await db.batch([
    db
      .prepare(
        `INSERT OR IGNORE INTO sync_workspaces (
          user_id, workspace_id, schema_version, latest_seq, min_valid_seq, created_at, updated_at
        ) VALUES (?1, ?2, ?3, 0, 0, ?4, ?4)`,
      )
      .bind(userId, workspaceId, SYNC_SCHEMA_VERSION, nowMs),
    db
      .prepare(
        `UPDATE sync_workspaces
         SET latest_seq = latest_seq + 1, updated_at = ?3
         WHERE user_id = ?1 AND workspace_id = ?2`,
      )
      .bind(userId, workspaceId, nowMs),
    conditionalWrite,
    db
      .prepare(
        `INSERT OR IGNORE INTO sync_mutations (
          user_id, workspace_id, mutation_id, status, result_json, created_at
        )
        SELECT
          user_id,
          workspace_id,
          ?1,
          CASE WHEN last_mutation_id = ?1 THEN 'applied' ELSE 'conflict' END,
          json_object(
            'entity_type', entity_type,
            'entity_id', entity_id,
            'revision', revision,
            'deleted_at', deleted_at,
            'required_resources', json(required_resources_json),
            'payload_json', payload_json,
            'origin_device_id', origin_device_id,
            'updated_at', updated_at
          ),
          ?2
        FROM sync_entities
        WHERE user_id = ?3 AND workspace_id = ?4 AND entity_type = ?5 AND entity_id = ?6`,
      )
      .bind(
        mutation.mutation_id,
        nowMs,
        userId,
        workspaceId,
        mutation.entity_type,
        mutation.entity_id,
      ),
    db
      .prepare(
        `INSERT OR IGNORE INTO sync_mutations (
          user_id, workspace_id, mutation_id, status, result_json, created_at
        ) VALUES (?1, ?2, ?3, 'conflict', '{"missing":true}', ?4)`,
      )
      .bind(userId, workspaceId, mutation.mutation_id, nowMs),
    db
      .prepare(
        `SELECT status, result_json
         FROM sync_mutations
         WHERE user_id = ?1 AND workspace_id = ?2 AND mutation_id = ?3`,
      )
      .bind(userId, workspaceId, mutation.mutation_id),
  ]);

  const mutationRow = (
    (batchResults[5].results ?? []) as Array<{
      status: "applied" | "conflict";
      result_json: string;
    }>
  )[0];
  if (!mutationRow) {
    throw new Error("Failed to read committed mutation receipt.");
  }

  const parsed = JSON.parse(mutationRow.result_json) as {
    missing?: boolean;
    entity_type?: string;
    entity_id?: string;
    revision?: number;
    deleted_at?: number | null;
    required_resources?: unknown;
    payload_json?: string;
    origin_device_id?: string;
    updated_at?: number;
  };

  if (mutationRow.status === "applied") {
    return {
      mutation_id: mutation.mutation_id,
      status: "applied",
      entity_type: parsed.entity_type ?? mutation.entity_type,
      entity_id: parsed.entity_id ?? mutation.entity_id,
      committed_revision: parsed.revision ?? mutation.base_revision + 1,
    };
  }

  const serverRequiredResources = Array.isArray(parsed.required_resources)
    ? parsed.required_resources.filter(
        (id): id is string => typeof id === "string" && SHA256_HEX_PATTERN.test(id),
      )
    : [];

  return {
    mutation_id: mutation.mutation_id,
    status: "conflict",
    entity_type: mutation.entity_type,
    entity_id: mutation.entity_id,
    server_record: parsed.missing
      ? null
      : {
          entity_type: parsed.entity_type ?? mutation.entity_type,
          entity_id: parsed.entity_id ?? mutation.entity_id,
          revision: parsed.revision ?? 0,
          deleted_at: parsed.deleted_at ?? null,
          required_resources: serverRequiredResources,
          payload_json: parsed.payload_json ?? "{}",
          origin_device_id: parsed.origin_device_id ?? "",
          updated_at: parsed.updated_at ?? 0,
        },
  };
}

export async function registerResource(
  db: D1Database,
  userId: string,
  workspaceId: string,
  resource: {
    resource_id: string;
    byte_size: number;
    storage_mode: StorageMode;
    object_key: string;
    registered_at: number;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO sync_resources (
        user_id, workspace_id, resource_id, byte_size, storage_mode, object_key, registered_at
      ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
      ON CONFLICT(user_id, workspace_id, resource_id) DO UPDATE SET
        storage_mode = CASE
          WHEN sync_resources.storage_mode = 'metadata_only' THEN excluded.storage_mode
          ELSE sync_resources.storage_mode
        END,
        object_key = CASE
          WHEN sync_resources.storage_mode = 'metadata_only' THEN excluded.object_key
          ELSE sync_resources.object_key
        END`,
    )
    .bind(
      userId,
      workspaceId,
      resource.resource_id,
      resource.byte_size,
      resource.storage_mode,
      resource.object_key,
      resource.registered_at,
    )
    .run();
}

export async function putInlineBlob(
  db: D1Database,
  userId: string,
  workspaceId: string,
  resourceId: string,
  bytes: Uint8Array,
  nowMs: number,
): Promise<void> {
  await db.batch([
    db
      .prepare(
        `INSERT OR IGNORE INTO sync_resource_blobs (
          user_id, workspace_id, resource_id, content_blob, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5)`,
      )
      .bind(userId, workspaceId, resourceId, bytes, nowMs),
    db
      .prepare(
        `INSERT INTO sync_resources (
          user_id, workspace_id, resource_id, byte_size, storage_mode, object_key, registered_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, '', ?6)
        ON CONFLICT(user_id, workspace_id, resource_id) DO UPDATE SET
          storage_mode = CASE
            WHEN sync_resources.storage_mode = 'metadata_only' THEN excluded.storage_mode
            ELSE sync_resources.storage_mode
          END`,
      )
      .bind(
        userId,
        workspaceId,
        resourceId,
        bytes.byteLength,
        STORAGE_MODES.d1Inline,
        nowMs,
      ),
  ]);
}

export async function readInlineBlob(
  db: D1Database,
  userId: string,
  workspaceId: string,
  resourceId: string,
): Promise<Uint8Array | null> {
  const row = await db
    .prepare(
      `SELECT content_blob FROM sync_resource_blobs
       WHERE user_id = ?1 AND workspace_id = ?2 AND resource_id = ?3`,
    )
    .bind(userId, workspaceId, resourceId)
    .first<{ content_blob: ArrayBuffer | Uint8Array | number[] }>();
  if (!row || !row.content_blob) return null;
  if (row.content_blob instanceof Uint8Array) return row.content_blob;
  if (row.content_blob instanceof ArrayBuffer) return new Uint8Array(row.content_blob);
  return new Uint8Array(row.content_blob);
}

export async function sumUserStorageBytes(
  db: D1Database,
  userId: string,
  workspaceId: string,
): Promise<number> {
  const row = await db
    .prepare(
      `SELECT COALESCE(SUM(byte_size), 0) AS total
       FROM sync_resources
       WHERE user_id = ?1 AND workspace_id = ?2 AND storage_mode IN ('vein_r2', 'byod_r2', 'd1_inline')`,
    )
    .bind(userId, workspaceId)
    .first<{ total: number }>();
  return Number(row?.total ?? 0);
}

export function validateMutationInput(raw: unknown): PushMutationInput | string {
  if (!raw || typeof raw !== "object") return "Mutation must be an object.";
  const m = raw as Record<string, unknown>;
  if (typeof m.mutation_id !== "string" || !MUTATION_ID_PATTERN.test(m.mutation_id)) {
    return "Invalid mutation_id.";
  }
  if (typeof m.entity_type !== "string" || !ALLOWED_ENTITY_TYPES.has(m.entity_type)) {
    return `Unsupported entity_type: ${String(m.entity_type)}`;
  }
  if (typeof m.entity_id !== "string" || !ENTITY_ID_PATTERN.test(m.entity_id)) {
    return "Invalid entity_id.";
  }
  if (m.op !== "upsert" && m.op !== "delete") {
    return "op must be 'upsert' or 'delete'.";
  }
  if (
    typeof m.base_revision !== "number" ||
    !Number.isInteger(m.base_revision) ||
    m.base_revision < 0
  ) {
    return "base_revision must be a non-negative integer.";
  }
  if (
    m.deleted_at !== undefined &&
    m.deleted_at !== null &&
    (typeof m.deleted_at !== "number" || !Number.isInteger(m.deleted_at))
  ) {
    return "deleted_at must be an integer timestamp or null.";
  }
  const requiredSet = new Set<string>();
  if (m.required_resources !== undefined) {
    if (!Array.isArray(m.required_resources)) {
      return "required_resources must be an array of SHA-256 hex strings.";
    }
    for (const r of m.required_resources) {
      if (typeof r !== "string" || !SHA256_HEX_PATTERN.test(r)) {
        return "Invalid resource_id in required_resources.";
      }
      requiredSet.add(r);
    }
  }
  const requiredResources = [...requiredSet].sort();
  if (typeof m.payload_json !== "string") {
    return "payload_json must be a JSON string.";
  }
  try {
    JSON.parse(m.payload_json);
  } catch {
    return "payload_json must be valid JSON.";
  }
  const payloadJson = m.payload_json;
  if (new TextEncoder().encode(payloadJson).byteLength > MAX_MUTATION_PAYLOAD_BYTES) {
    return "Mutation payload exceeds maximum allowed size.";
  }
  const clientUpdatedAt =
    typeof m.client_updated_at === "number" && Number.isInteger(m.client_updated_at)
      ? m.client_updated_at
      : Date.now();

  return {
    mutation_id: m.mutation_id,
    entity_type: m.entity_type,
    entity_id: m.entity_id,
    op: m.op,
    base_revision: m.base_revision,
    deleted_at: (m.deleted_at as number | null | undefined) ?? null,
    required_resources: requiredResources,
    payload_json: payloadJson,
    client_updated_at: clientUpdatedAt,
  };
}

export function isInlineEligible(byteSize: number, mimeType: string): boolean {
  if (byteSize < 0 || byteSize > MAX_INLINE_BLOB_BYTES) return false;
  const normalized = mimeType.split(";")[0]?.trim().toLowerCase() ?? "";
  if (!normalized) return false;
  return (
    normalized.startsWith("text/") ||
    normalized === "application/json" ||
    normalized === "application/markdown"
  );
}

export function validateR2ByteSize(byteSize: number): boolean {
  return Number.isInteger(byteSize) && byteSize >= 0 && byteSize <= MAX_R2_BLOB_BYTES;
}

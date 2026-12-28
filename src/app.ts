import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { authenticateSyncRequest } from "./auth";
import {
  BLOB_STORE_CAPABILITIES,
  DEFAULT_PULL_LIMIT,
  DEFAULT_WORKSPACE_ID,
  DEVICE_ID_PATTERN,
  MAX_BLOB_BATCH_SIZE,
  MAX_BODY_BYTES,
  MAX_INLINE_BLOB_BYTES,
  MAX_PULL_LIMIT,
  MAX_PUSH_MUTATIONS,
  MAX_R2_BLOB_BYTES,
  PRESIGN_EXPIRES_SECONDS,
  R2_KEY_HASH_PREFIX_LENGTH,
  SHA256_HEX_PATTERN,
  STORAGE_MODES,
  SYNC_PROTOCOL_VERSION,
  SYNC_SCHEMA_VERSION,
  USER_PATH_SEGMENT_PATTERN,
  WORKSPACE_ID_PATTERN,
  extensionForMime,
  type StorageMode,
} from "./constants";
import { sha256Hex } from "./crypto";
import { resolveDatabase } from "./db/shard";
import {
  ensureWorkspace,
  isInlineEligible,
  pullChanges,
  pushSingleMutation,
  putInlineBlob,
  readInlineBlob,
  readResourceDescriptors,
  registerResource,
  resolveBlobStoreCapability,
  serializeResourceDescriptors,
  sumUserStorageBytes,
  validateMutationInput,
  validateR2ByteSize,
  verifyByodOwner,
  type PushMutationInput,
} from "./db/sync-store";
import { presignR2Url } from "./presign";
import type { AppBindings, Env, SyncPrincipal } from "./types";

function apiError(
  status: number,
  code: string,
  message: string,
  details?: Record<string, unknown>,
): Response {
  return Response.json(
    { error: { code, message, ...(details ? { details } : {}) } },
    {
      status,
      headers: {
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      },
    },
  );
}

function userR2Prefix(principal: SyncPrincipal): string {
  const segment = USER_PATH_SEGMENT_PATTERN.test(principal.userId)
    ? principal.userId
    : principal.userHash.slice(0, R2_KEY_HASH_PREFIX_LENGTH);
  return `${segment}/`;
}

function r2ObjectKey(
  principal: SyncPrincipal,
  workspaceId: string,
  resourceId: string,
  mimeType = "",
): string {
  const shortId = resourceId.slice(0, R2_KEY_HASH_PREFIX_LENGTH);
  const ext = extensionForMime(mimeType);
  return `${userR2Prefix(principal)}${workspaceId}/${shortId}${ext}`;
}

function r2Host(env: Env): string {
  return `${env.R2_ACCOUNT_ID!.trim()}.r2.cloudflarestorage.com`;
}

function r2StorageMode(principal: SyncPrincipal): StorageMode {
  return principal.mode === "official" ? STORAGE_MODES.veinR2 : STORAGE_MODES.byodR2;
}

async function checkStorageQuota(
  db: D1Database,
  env: Env,
  userId: string,
  workspaceId: string,
  incomingBytes: number,
): Promise<Response | null> {
  const maxQuota = Number(env.MAX_USER_STORAGE_BYTES ?? 0);
  if (maxQuota <= 0) return null;
  const used = await sumUserStorageBytes(db, userId, workspaceId);
  if (used + incomingBytes > maxQuota) {
    return apiError(413, "STORAGE_QUOTA_EXCEEDED", "Account sync storage quota exceeded.", {
      used_bytes: used,
      max_bytes: maxQuota,
    });
  }
  return null;
}

interface ParsedBlobRef {
  resourceId: string;
  byteSize: number;
  mimeType: string;
}

async function parseJSONBody(request: Request): Promise<unknown | Response> {
  try {
    return await request.json();
  } catch {
    return apiError(400, "INVALID_JSON", "Expected JSON request body.");
  }
}

async function parseBlobRefBody(request: Request): Promise<ParsedBlobRef | Response> {
  const body = await parseJSONBody(request);
  if (body instanceof Response) return body;
  const rec = body && typeof body === "object" ? (body as Record<string, unknown>) : null;
  if (
    !rec ||
    typeof rec.resource_id !== "string" ||
    !SHA256_HEX_PATTERN.test(rec.resource_id) ||
    typeof rec.byte_size !== "number" ||
    !validateR2ByteSize(rec.byte_size)
  ) {
    return apiError(400, "INVALID_REQUEST", "Valid resource_id and byte_size are required.");
  }
  return {
    resourceId: rec.resource_id,
    byteSize: rec.byte_size,
    mimeType: typeof rec.mime_type === "string" ? rec.mime_type : "",
  };
}

export function createSyncApp() {
  const app = new Hono<AppBindings>();

  app.use("*", async (c, next) => {
    await next();
    c.header("x-content-type-options", "nosniff");
    c.header("cache-control", "no-store");
  });

  app.get("/health", (c) => c.text("ok"));

  app.use(
    "/v1/*",
    bodyLimit({
      maxSize: MAX_BODY_BYTES,
      onError: () =>
        apiError(413, "PAYLOAD_TOO_LARGE", "Request body exceeds maximum size."),
    }),
  );

  // Authenticate every /v1/* route with audience-bound EdDSA JWT and validate protocol headers.
  app.use("/v1/*", async (c, next) => {
    const protocolHeader = c.req.header("x-vein-sync-protocol");
    if (protocolHeader !== undefined && Number(protocolHeader) !== SYNC_PROTOCOL_VERSION) {
      return apiError(
        426,
        "SCHEMA_MISMATCH",
        `Unsupported sync protocol version: ${protocolHeader}.`,
        { expected_protocol_version: SYNC_PROTOCOL_VERSION },
      );
    }

    const auth = await authenticateSyncRequest(c.req.raw, c.env);
    if (!auth.ok) {
      return apiError(auth.status, auth.code, auth.message);
    }

    const workspaceId = (c.req.header("x-vein-workspace-id") ?? DEFAULT_WORKSPACE_ID).trim();
    if (!WORKSPACE_ID_PATTERN.test(workspaceId)) {
      return apiError(400, "INVALID_WORKSPACE_ID", "Invalid X-Vein-Workspace-Id header.");
    }

    const deviceId = (c.req.header("x-vein-device-id") ?? "unknown-device").trim();
    if (!DEVICE_ID_PATTERN.test(deviceId)) {
      return apiError(400, "INVALID_DEVICE_ID", "Invalid X-Vein-Device-Id header.");
    }

    if (auth.principal.mode === "byod") {
      const configuredOwner = c.env.OWNER_USER_ID?.trim();
      const allowed = configuredOwner
        ? auth.principal.userId === configuredOwner
        : await verifyByodOwner(
            resolveDatabase(c.env, auth.principal),
            auth.principal.userId,
            Date.now(),
            c.req.method === "GET" && c.req.path === "/v1/sync/handshake",
          );
      if (!allowed) {
        return apiError(
          403,
          "FORBIDDEN",
          "Authenticated user does not own this BYOD sync endpoint.",
        );
      }
    }

    c.set("principal", auth.principal);
    c.set("workspaceId", workspaceId);
    c.set("deviceId", deviceId);
    await next();
  });

  app.get("/v1/sync/handshake", async (c) => {
    const principal = c.get("principal");
    const workspaceId = c.get("workspaceId");
    const db = resolveDatabase(c.env, principal);
    const nowMs = Date.now();
    const workspace = await ensureWorkspace(db, principal.userId, workspaceId, nowMs);
    if (workspace.schema_version !== SYNC_SCHEMA_VERSION) {
      return apiError(
        426,
        "SCHEMA_MISMATCH",
        "D1 workspace schema version does not match this Worker.",
        {
          actual_schema_version: workspace.schema_version,
          expected_schema_version: SYNC_SCHEMA_VERSION,
        },
      );
    }
    const blobStore = resolveBlobStoreCapability(c.env);
    return c.json({
      protocol_version: SYNC_PROTOCOL_VERSION,
      schema_version: workspace.schema_version,
      mode: principal.mode,
      user_id: principal.userId,
      workspace_id: workspaceId,
      min_valid_seq: workspace.min_valid_seq,
      latest_seq: workspace.latest_seq,
      server_time: nowMs,
      capabilities: {
        blob_store: blobStore,
        max_inline_blob_bytes: MAX_INLINE_BLOB_BYTES,
        max_r2_blob_bytes: MAX_R2_BLOB_BYTES,
        max_push_mutations: MAX_PUSH_MUTATIONS,
        max_pull_limit: MAX_PULL_LIMIT,
        realtime: Boolean(c.env.SYNC_HUB),
      },
    });
  });

  app.get("/v1/sync/ws", async (c) => {
    if (!c.env.SYNC_HUB) {
      return apiError(501, "REALTIME_UNAVAILABLE", "Real-time sync broadcast is not configured.");
    }
    if (c.req.header("upgrade")?.toLowerCase() !== "websocket") {
      return apiError(426, "UPGRADE_REQUIRED", "Expected WebSocket upgrade request.");
    }
    const principal = c.get("principal");
    const workspaceId = c.get("workspaceId");
    const hub = c.env.SYNC_HUB.getByName(`${principal.userHash}:${workspaceId}`);
    return hub.fetch(c.req.raw);
  });

  app.get("/v1/sync/pull", async (c) => {
    const principal = c.get("principal");
    const workspaceId = c.get("workspaceId");
    const cursorRaw = c.req.query("cursor") ?? "0";
    const limitRaw = c.req.query("limit") ?? String(DEFAULT_PULL_LIMIT);
    const cursor = Number(cursorRaw);
    const limit = Number(limitRaw);

    if (!Number.isInteger(cursor) || cursor < 0) {
      return apiError(400, "INVALID_CURSOR", "cursor must be a non-negative integer.");
    }
    if (!Number.isInteger(limit) || limit < 1 || limit > MAX_PULL_LIMIT) {
      return apiError(
        400,
        "INVALID_LIMIT",
        `limit must be an integer between 1 and ${MAX_PULL_LIMIT}.`,
      );
    }

    const db = resolveDatabase(c.env, principal);
    const outcome = await pullChanges(
      db,
      principal.userId,
      workspaceId,
      cursor,
      limit,
      Date.now(),
    );

    if (outcome.kind === "schema_mismatch") {
      return apiError(426, "SCHEMA_MISMATCH", "D1 workspace schema mismatch.", {
        actual_schema_version: outcome.actualSchemaVersion,
        expected_schema_version: SYNC_SCHEMA_VERSION,
      });
    }
    if (outcome.kind === "cursor_expired") {
      return apiError(
        410,
        "CURSOR_EXPIRED",
        "Client sync cursor is older than tombstone retention window; full resync required.",
        {
          min_valid_seq: outcome.minValidSeq,
          latest_seq: outcome.latestSeq,
        },
      );
    }

    return c.json({
      changes: outcome.changes,
      resources: outcome.resources,
      next_cursor: outcome.nextCursor,
      has_more: outcome.hasMore,
      latest_seq: outcome.latestSeq,
    });
  });

  app.post("/v1/sync/push", async (c) => {
    const principal = c.get("principal");
    const workspaceId = c.get("workspaceId");
    const deviceId = c.get("deviceId");

    const body = await parseJSONBody(c.req.raw);
    if (body instanceof Response) return body;
    if (!body || typeof body !== "object" || !Array.isArray((body as { mutations?: unknown }).mutations)) {
      return apiError(400, "INVALID_REQUEST", "mutations array is required.");
    }
    const rawMutations = (body as { mutations: unknown[] }).mutations;
    if (rawMutations.length === 0) {
      return c.json({ results: [] });
    }
    if (rawMutations.length > MAX_PUSH_MUTATIONS) {
      return apiError(
        413,
        "PAYLOAD_TOO_LARGE",
        `At most ${MAX_PUSH_MUTATIONS} mutations are allowed per push.`,
      );
    }

    const parsedMutations: PushMutationInput[] = [];
    const allRequiredResources = new Set<string>();
    for (const raw of rawMutations) {
      const validated = validateMutationInput(raw);
      if (typeof validated === "string") {
        return apiError(400, "INVALID_MUTATION", validated);
      }
      parsedMutations.push(validated);
      for (const resId of validated.required_resources) {
        allRequiredResources.add(resId);
      }
    }

    const db = resolveDatabase(c.env, principal);
    const nowMs = Date.now();
    const workspace = await ensureWorkspace(db, principal.userId, workspaceId, nowMs);
    if (workspace.schema_version !== SYNC_SCHEMA_VERSION) {
      return apiError(426, "SCHEMA_MISMATCH", "D1 workspace schema mismatch.", {
        actual_schema_version: workspace.schema_version,
        expected_schema_version: SYNC_SCHEMA_VERSION,
      });
    }

    // Verify all referenced immutable resources have been registered before accepting metadata writes.
    if (allRequiredResources.size > 0) {
      const existingResources = await readResourceDescriptors(
        db,
        principal.userId,
        workspaceId,
        [...allRequiredResources],
      );
      const missing = [...allRequiredResources].filter((id) => !existingResources.has(id));
      if (missing.length > 0) {
        return apiError(
          409,
          "MISSING_RESOURCES",
          "Referenced immutable resources must be uploaded or registered before pushing metadata.",
          { missing_resources: missing },
        );
      }
    }

    const results = [];
    let appliedCount = 0;
    for (const mutation of parsedMutations) {
      const result = await pushSingleMutation(
        db,
        principal.userId,
        workspaceId,
        deviceId,
        mutation,
        Date.now(),
      );
      if (result.status === "applied") {
        appliedCount++;
      }
      results.push(result);
    }

    if (appliedCount > 0 && c.env.SYNC_HUB) {
      const latest = await ensureWorkspace(db, principal.userId, workspaceId, Date.now());
      const hub = c.env.SYNC_HUB.getByName(`${principal.userHash}:${workspaceId}`);
      const notify = hub.broadcast(latest.latest_seq, deviceId).catch(() => {});
      try {
        c.executionCtx.waitUntil(notify);
      } catch {
        await notify;
      }
    }

    // Intentionally omit next_cursor: only Pull may advance the client pull cursor.
    return c.json({ results });
  });

  app.post("/v1/blobs/check", async (c) => {
    const principal = c.get("principal");
    const workspaceId = c.get("workspaceId");
    const body = await parseJSONBody(c.req.raw);
    if (body instanceof Response) return body;
    const items =
      body && typeof body === "object" && Array.isArray((body as { resources?: unknown }).resources)
        ? (body as { resources: unknown[] }).resources
        : null;
    if (!items || items.length > MAX_BLOB_BATCH_SIZE) {
      return apiError(
        400,
        "INVALID_REQUEST",
        `resources array (max ${MAX_BLOB_BATCH_SIZE} items) is required.`,
      );
    }

    const validated: Array<{ resource_id: string; byte_size: number; mime_type: string }> = [];
    for (const item of items) {
      if (!item || typeof item !== "object") {
        return apiError(400, "INVALID_REQUEST", "Invalid resource entry.");
      }
      const rec = item as Record<string, unknown>;
      if (typeof rec.resource_id !== "string" || !SHA256_HEX_PATTERN.test(rec.resource_id)) {
        return apiError(400, "INVALID_RESOURCE_ID", "resource_id must be 64-char lowercase SHA-256 hex.");
      }
      if (typeof rec.byte_size !== "number" || !Number.isInteger(rec.byte_size) || rec.byte_size < 0) {
        return apiError(400, "INVALID_BYTE_SIZE", "byte_size must be a non-negative integer.");
      }
      const mimeType = typeof rec.mime_type === "string" ? rec.mime_type : "";
      validated.push({
        resource_id: rec.resource_id,
        byte_size: rec.byte_size,
        mime_type: mimeType,
      });
    }

    const db = resolveDatabase(c.env, principal);
    const existingMap = await readResourceDescriptors(
      db,
      principal.userId,
      workspaceId,
      validated.map((v) => v.resource_id),
    );
    const capability = resolveBlobStoreCapability(c.env);

    const existing: string[] = [];
    const uploadRequired: string[] = [];
    const inlineResources: string[] = [];
    const metadataOnly: string[] = [];

    for (const item of validated) {
      const found = existingMap.get(item.resource_id);
      if (found && found.storage_mode !== STORAGE_MODES.metadataOnly) {
        existing.push(item.resource_id);
        continue;
      }
      if (isInlineEligible(item.byte_size, item.mime_type)) {
        uploadRequired.push(item.resource_id);
        inlineResources.push(item.resource_id);
      } else if (
        capability !== BLOB_STORE_CAPABILITIES.d1InlineBounded &&
        validateR2ByteSize(item.byte_size)
      ) {
        uploadRequired.push(item.resource_id);
      } else {
        metadataOnly.push(item.resource_id);
      }
    }

    return c.json({
      blob_store: capability,
      existing,
      upload_required: uploadRequired,
      inline_resources: inlineResources,
      metadata_only: metadataOnly,
    });
  });

  app.post("/v1/blobs/descriptors", async (c) => {
    const principal = c.get("principal");
    const workspaceId = c.get("workspaceId");
    const body = await parseJSONBody(c.req.raw);
    if (body instanceof Response) return body;
    const rawIds =
      body &&
      typeof body === "object" &&
      Array.isArray((body as { resource_ids?: unknown }).resource_ids)
        ? (body as { resource_ids: unknown[] }).resource_ids
        : null;
    if (!rawIds || rawIds.length > MAX_BLOB_BATCH_SIZE) {
      return apiError(
        400,
        "INVALID_REQUEST",
        `resource_ids array (max ${MAX_BLOB_BATCH_SIZE} items) is required.`,
      );
    }

    const resourceIds: string[] = [];
    for (const item of rawIds) {
      if (typeof item !== "string" || !SHA256_HEX_PATTERN.test(item)) {
        return apiError(
          400,
          "INVALID_RESOURCE_ID",
          "resource_ids entries must be 64-char lowercase SHA-256 hex.",
        );
      }
      resourceIds.push(item);
    }

    const db = resolveDatabase(c.env, principal);
    const found = await readResourceDescriptors(
      db,
      principal.userId,
      workspaceId,
      resourceIds,
    );
    return c.json({ descriptors: serializeResourceDescriptors(found) });
  });

  app.post("/v1/blobs/presign-put", async (c) => {
    const principal = c.get("principal");
    const workspaceId = c.get("workspaceId");
    const capability = resolveBlobStoreCapability(c.env);
    if (capability !== BLOB_STORE_CAPABILITIES.r2Presigned) {
      return apiError(
        400,
        "PRESIGN_UNAVAILABLE",
        `Presigned R2 upload is not configured (current capability: ${capability}).`,
      );
    }

    const parsed = await parseBlobRefBody(c.req.raw);
    if (parsed instanceof Response) return parsed;

    const db = resolveDatabase(c.env, principal);
    const quotaErr = await checkStorageQuota(db, c.env, principal.userId, workspaceId, parsed.byteSize);
    if (quotaErr) return quotaErr;

    const key = r2ObjectKey(principal, workspaceId, parsed.resourceId, parsed.mimeType);
    const signed = await presignR2Url({
      method: "PUT",
      host: r2Host(c.env),
      path: `/${c.env.R2_BUCKET_NAME!.trim()}/${key}`,
      accessKeyId: c.env.R2_ACCESS_KEY_ID!.trim(),
      secretAccessKey: c.env.R2_SECRET_ACCESS_KEY!.trim(),
      region: "auto",
      expiresInSeconds: PRESIGN_EXPIRES_SECONDS,
    });

    return c.json({
      resource_id: parsed.resourceId,
      object_key: key,
      upload_url: signed.url,
      expires_at: signed.expiresAt,
      storage_mode: r2StorageMode(principal),
    });
  });

  app.post("/v1/blobs/confirm", async (c) => {
    const principal = c.get("principal");
    const workspaceId = c.get("workspaceId");
    const parsed = await parseBlobRefBody(c.req.raw);
    if (parsed instanceof Response) return parsed;

    const db = resolveDatabase(c.env, principal);
    const existing = (
      await readResourceDescriptors(db, principal.userId, workspaceId, [parsed.resourceId])
    ).get(parsed.resourceId);
    if (existing && existing.storage_mode !== STORAGE_MODES.metadataOnly) {
      return c.json({
        resource_id: existing.resource_id,
        byte_size: existing.byte_size,
        storage_mode: existing.storage_mode,
        object_key: existing.object_key,
      });
    }

    const key = r2ObjectKey(principal, workspaceId, parsed.resourceId, parsed.mimeType);
    if (c.env.BLOBS) {
      const head = await c.env.BLOBS.head(key);
      if (!head) {
        return apiError(404, "BLOB_NOT_FOUND", "Uploaded R2 object was not found.");
      }
      if (head.size !== parsed.byteSize) {
        return apiError(409, "BLOB_SIZE_MISMATCH", "Uploaded R2 object size does not match.");
      }
    }

    const storageMode = r2StorageMode(principal);
    await registerResource(db, principal.userId, workspaceId, {
      resource_id: parsed.resourceId,
      byte_size: parsed.byteSize,
      storage_mode: storageMode,
      object_key: key,
      registered_at: Date.now(),
    });

    return c.json({
      resource_id: parsed.resourceId,
      byte_size: parsed.byteSize,
      storage_mode: storageMode,
      object_key: key,
    });
  });

  // Register an externally stored resource (e.g., BYOD D1 referencing a large blob stored in Vein Private R2 or metadata_only).
  app.post("/v1/blobs/register", async (c) => {
    const principal = c.get("principal");
    const workspaceId = c.get("workspaceId");
    const body = await parseJSONBody(c.req.raw);
    if (body instanceof Response) return body;
    const rec = body && typeof body === "object" ? (body as Record<string, unknown>) : null;
    if (
      !rec ||
      typeof rec.resource_id !== "string" ||
      !SHA256_HEX_PATTERN.test(rec.resource_id) ||
      typeof rec.byte_size !== "number" ||
      !Number.isInteger(rec.byte_size) ||
      rec.byte_size < 0
    ) {
      return apiError(400, "INVALID_REQUEST", "Valid resource_id and byte_size are required.");
    }
    const storageMode = rec.storage_mode;
    if (
      storageMode !== STORAGE_MODES.veinR2 &&
      storageMode !== STORAGE_MODES.metadataOnly
    ) {
      return apiError(
        400,
        "INVALID_STORAGE_MODE",
        "External registration only accepts 'vein_r2' or 'metadata_only'.",
      );
    }
    const objectKey = typeof rec.object_key === "string" ? rec.object_key.trim() : "";
    if (storageMode === STORAGE_MODES.veinR2 && !objectKey.startsWith(userR2Prefix(principal))) {
      return apiError(400, "INVALID_OBJECT_KEY", "vein_r2 object_key must belong to the authenticated user.");
    }

    const db = resolveDatabase(c.env, principal);
    await registerResource(db, principal.userId, workspaceId, {
      resource_id: rec.resource_id,
      byte_size: rec.byte_size,
      storage_mode: storageMode,
      object_key: objectKey,
      registered_at: Date.now(),
    });

    return c.json({
      resource_id: rec.resource_id,
      byte_size: rec.byte_size,
      storage_mode: storageMode,
      object_key: objectKey,
    });
  });

  // Direct immutable byte upload: supports D1 inline (<= 512 KiB) or R2 binding upload.
  app.put("/v1/blobs/:resourceId", async (c) => {
    const principal = c.get("principal");
    const workspaceId = c.get("workspaceId");
    const resourceId = c.req.param("resourceId");
    if (!SHA256_HEX_PATTERN.test(resourceId)) {
      return apiError(400, "INVALID_RESOURCE_ID", "resourceId must be 64-char SHA-256 hex.");
    }

    const capability = resolveBlobStoreCapability(c.env);
    const rawBytes = new Uint8Array(await c.req.arrayBuffer());
    const actualHash = await sha256Hex(rawBytes);
    if (actualHash !== resourceId) {
      return apiError(
        400,
        "DIGEST_MISMATCH",
        "Uploaded bytes SHA-256 digest does not match resourceId.",
      );
    }

    const db = resolveDatabase(c.env, principal);
    const nowMs = Date.now();
    const mimeType = c.req.header("content-type") ?? "";
    const quotaErr = await checkStorageQuota(db, c.env, principal.userId, workspaceId, rawBytes.byteLength);
    if (quotaErr) return quotaErr;

    // Always store small UTF-8 text/Markdown/JSON resources directly in D1 so articles remain readable and avoid R2 small-file clutter.
    if (isInlineEligible(rawBytes.byteLength, mimeType)) {
      await putInlineBlob(db, principal.userId, workspaceId, resourceId, rawBytes, nowMs);
      return c.json({
        resource_id: resourceId,
        byte_size: rawBytes.byteLength,
        storage_mode: STORAGE_MODES.d1Inline,
      });
    }

    if (capability === BLOB_STORE_CAPABILITIES.d1InlineBounded) {
      return apiError(
        413,
        "INLINE_BLOB_LIMIT_EXCEEDED",
        `D1 inline storage only accepts text/JSON blobs up to ${MAX_INLINE_BLOB_BYTES} bytes.`,
        { max_inline_blob_bytes: MAX_INLINE_BLOB_BYTES },
      );
    }

    if (c.env.BLOBS) {
      if (!validateR2ByteSize(rawBytes.byteLength)) {
        return apiError(413, "PAYLOAD_TOO_LARGE", "Blob exceeds maximum R2 size.");
      }
      const key = r2ObjectKey(principal, workspaceId, resourceId, mimeType);
      await c.env.BLOBS.put(key, rawBytes, {
        httpMetadata: {
          contentType: mimeType.split(";")[0]?.trim() || "application/octet-stream",
        },
      });
      const storageMode = r2StorageMode(principal);
      await registerResource(db, principal.userId, workspaceId, {
        resource_id: resourceId,
        byte_size: rawBytes.byteLength,
        storage_mode: storageMode,
        object_key: key,
        registered_at: nowMs,
      });
      return c.json({
        resource_id: resourceId,
        byte_size: rawBytes.byteLength,
        storage_mode: storageMode,
        object_key: key,
      });
    }

    return apiError(400, "USE_PRESIGNED_PUT", "Use /v1/blobs/presign-put for this endpoint.");
  });

  app.get("/v1/blobs/:resourceId", async (c) => {
    const principal = c.get("principal");
    const workspaceId = c.get("workspaceId");
    const resourceId = c.req.param("resourceId");
    if (!SHA256_HEX_PATTERN.test(resourceId)) {
      return apiError(400, "INVALID_RESOURCE_ID", "resourceId must be 64-char SHA-256 hex.");
    }

    const db = resolveDatabase(c.env, principal);
    const descriptors = await readResourceDescriptors(
      db,
      principal.userId,
      workspaceId,
      [resourceId],
    );
    const descriptor = descriptors.get(resourceId);
    if (!descriptor) {
      return apiError(404, "BLOB_NOT_FOUND", "Resource is not registered in this workspace.");
    }

    if (descriptor.storage_mode === STORAGE_MODES.d1Inline) {
      const bytes = await readInlineBlob(db, principal.userId, workspaceId, resourceId);
      if (!bytes) {
        return apiError(404, "BLOB_NOT_FOUND", "Inline blob data is missing.");
      }
      return new Response(bytes, {
        status: 200,
        headers: {
          "content-type": "application/octet-stream",
          "x-vein-resource-id": resourceId,
          "x-vein-storage-mode": STORAGE_MODES.d1Inline,
          "cache-control": "private, max-age=31536000, immutable",
        },
      });
    }

    if (
      descriptor.storage_mode === STORAGE_MODES.byodR2 ||
      descriptor.storage_mode === STORAGE_MODES.veinR2
    ) {
      const capability = resolveBlobStoreCapability(c.env);
      if (
        descriptor.storage_mode === STORAGE_MODES.veinR2 &&
        principal.mode !== "official"
      ) {
        return apiError(
          422,
          "EXTERNAL_BLOB_HOSTED_ON_VEIN",
          "This resource is stored on Vein Private R2; fetch it from the official sync endpoint.",
          { storage_mode: descriptor.storage_mode, object_key: descriptor.object_key },
        );
      }

      if (capability === BLOB_STORE_CAPABILITIES.r2Presigned) {
        const signed = await presignR2Url({
          method: "GET",
          host: r2Host(c.env),
          path: `/${c.env.R2_BUCKET_NAME!.trim()}/${descriptor.object_key}`,
          accessKeyId: c.env.R2_ACCESS_KEY_ID!.trim(),
          secretAccessKey: c.env.R2_SECRET_ACCESS_KEY!.trim(),
          region: "auto",
          expiresInSeconds: PRESIGN_EXPIRES_SECONDS,
        });
        return c.json({
          resource_id: resourceId,
          storage_mode: descriptor.storage_mode,
          download_url: signed.url,
          expires_at: signed.expiresAt,
        });
      }

      if (c.env.BLOBS) {
        const object = await c.env.BLOBS.get(descriptor.object_key);
        if (!object) {
          return apiError(404, "BLOB_NOT_FOUND", "R2 object not found.");
        }
        return new Response(object.body, {
          status: 200,
          headers: {
            "content-type": "application/octet-stream",
            "x-vein-resource-id": resourceId,
            "x-vein-storage-mode": descriptor.storage_mode,
            "cache-control": "private, max-age=31536000, immutable",
          },
        });
      }
    }

    return apiError(
      404,
      "BLOB_LOCAL_ONLY",
      "This resource only has metadata in D1; its bytes remain local.",
    );
  });

  app.notFound(() => apiError(404, "NOT_FOUND", "Endpoint not found."));
  app.onError((err) => {
    console.error("Sync worker internal error:", err instanceof Error ? err.message : "unknown");
    return apiError(500, "INTERNAL_ERROR", "Sync request could not be completed.");
  });

  return app;
}

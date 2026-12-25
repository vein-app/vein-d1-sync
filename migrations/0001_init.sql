-- Vein Cloudflare D1 multi-device sync schema (baseline v1).
-- Shared identically by Vein Official (sharded multi-tenant) and Open-Source BYOD deployments.

CREATE TABLE IF NOT EXISTS sync_owner (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    owner_user_id TEXT NOT NULL,
    claimed_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_workspaces (
    user_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 1,
    latest_seq INTEGER NOT NULL DEFAULT 0,
    min_valid_seq INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, workspace_id)
);

CREATE TABLE IF NOT EXISTS sync_entities (
    user_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    sync_seq INTEGER NOT NULL,
    deleted_at INTEGER,
    payload_json TEXT NOT NULL,
    origin_device_id TEXT NOT NULL,
    last_mutation_id TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, workspace_id, entity_type, entity_id)
);

CREATE INDEX IF NOT EXISTS idx_sync_entities_pull
    ON sync_entities (user_id, workspace_id, sync_seq);

CREATE TABLE IF NOT EXISTS sync_mutations (
    user_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    mutation_id TEXT NOT NULL,
    status TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, workspace_id, mutation_id)
);

CREATE INDEX IF NOT EXISTS idx_sync_mutations_gc
    ON sync_mutations (created_at);

CREATE TABLE IF NOT EXISTS sync_resources (
    user_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    byte_size INTEGER NOT NULL,
    storage_mode TEXT NOT NULL,
    object_key TEXT NOT NULL DEFAULT '',
    registered_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, workspace_id, resource_id)
);

CREATE TABLE IF NOT EXISTS sync_resource_blobs (
    user_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    content_blob BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, workspace_id, resource_id)
);

-- Read-only inspection views for Cloudflare D1 console readability.
CREATE VIEW IF NOT EXISTS v_articles AS
SELECT
    c.user_id,
    c.workspace_id,
    c.entity_id AS article_id,
    c.revision AS content_revision,
    json_extract(v.payload_json, '$.title') AS title,
    json_extract(v.payload_json, '$.summary') AS summary,
    json_extract(c.payload_json, '$.word_count') AS word_count,
    CAST(b.content_blob AS TEXT) AS body_markdown,
    json_extract(v.payload_json, '$.body_resource_id') AS body_resource_id,
    c.updated_at,
    c.deleted_at
FROM sync_entities c
LEFT JOIN sync_entities v
    ON v.user_id = c.user_id
    AND v.workspace_id = c.workspace_id
    AND v.entity_type = 'article_version'
    AND v.entity_id = c.entity_id || ':' || CAST(json_extract(c.payload_json, '$.current_revision') AS TEXT)
LEFT JOIN sync_resource_blobs b
    ON b.user_id = c.user_id
    AND b.workspace_id = c.workspace_id
    AND b.resource_id = json_extract(v.payload_json, '$.body_resource_id')
WHERE c.entity_type = 'article_content';

CREATE VIEW IF NOT EXISTS v_materials AS
SELECT
    m.user_id,
    m.workspace_id,
    m.entity_id AS material_id,
    m.revision AS content_revision,
    json_extract(m.payload_json, '$.title') AS title,
    json_extract(m.payload_json, '$.kind') AS kind,
    CAST(b.content_blob AS TEXT) AS body_text,
    m.updated_at,
    m.deleted_at
FROM sync_entities m
LEFT JOIN sync_resource_blobs b
    ON b.user_id = m.user_id
    AND b.workspace_id = m.workspace_id
    AND b.resource_id = json_extract(m.payload_json, '$.body_resource_id')
WHERE m.entity_type = 'material_content';

CREATE VIEW IF NOT EXISTS v_conversations AS
SELECT
    user_id,
    workspace_id,
    entity_id AS conversation_id,
    revision AS management_revision,
    json_extract(payload_json, '$.title') AS title,
    json_extract(payload_json, '$.management_state') AS management_state,
    updated_at,
    deleted_at
FROM sync_entities
WHERE entity_type = 'conversation';

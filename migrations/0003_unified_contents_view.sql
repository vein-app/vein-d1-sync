-- Replace legacy article/material views with the unified contents inspection view.
DROP VIEW IF EXISTS v_articles;
DROP VIEW IF EXISTS v_materials;

CREATE VIEW IF NOT EXISTS v_contents AS
SELECT
    c.user_id,
    c.workspace_id,
    c.entity_id AS content_id,
    c.revision AS content_revision,
    json_extract(c.payload_json, '$.media_kind') AS media_kind,
    json_extract(c.payload_json, '$.title') AS title,
    json_extract(c.payload_json, '$.document.summary') AS summary,
    json_extract(c.payload_json, '$.word_count') AS word_count,
    CAST(b.content_blob AS TEXT) AS body_markdown,
    json_extract(c.payload_json, '$.body_resource_id') AS body_resource_id,
    c.updated_at,
    c.deleted_at
FROM sync_entities c
LEFT JOIN sync_resource_blobs b
    ON b.user_id = c.user_id
    AND b.workspace_id = c.workspace_id
    AND b.resource_id = json_extract(c.payload_json, '$.body_resource_id')
WHERE c.entity_type = 'content';

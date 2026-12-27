-- Consolidate legacy conversation sync entities and inspection view to thread naming.

DROP VIEW IF EXISTS v_conversations;

UPDATE sync_entities SET entity_type = 'thread' WHERE entity_type = 'conversation';
UPDATE sync_entities SET entity_type = 'thread_message' WHERE entity_type = 'conversation_message';
UPDATE sync_entities SET entity_type = 'thread_attachment' WHERE entity_type = 'conversation_attachment';
UPDATE sync_entities SET entity_type = 'thread_notice' WHERE entity_type = 'conversation_notice';
UPDATE sync_entities SET entity_type = 'thread_notice_read' WHERE entity_type = 'conversation_notice_read';

CREATE VIEW IF NOT EXISTS v_threads AS
SELECT
    user_id,
    workspace_id,
    entity_id AS thread_id,
    revision AS management_revision,
    json_extract(payload_json, '$.title') AS title,
    json_extract(payload_json, '$.management_state') AS management_state,
    updated_at,
    deleted_at
FROM sync_entities
WHERE entity_type = 'thread';

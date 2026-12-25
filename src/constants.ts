export const SYNC_PROTOCOL_VERSION = 1;
export const SYNC_SCHEMA_VERSION = 1;

export const DEFAULT_WORKSPACE_ID = "default";
export const SYNC_AUDIENCE_PREFIX = "urn:vein:sync:";
export const SYNC_REQUIRED_SCOPE = "sync";

export const MAX_INLINE_BLOB_BYTES = 512 * 1024; // 512 KiB for free D1-only mode
export const MAX_R2_BLOB_BYTES = 50 * 1024 * 1024; // 50 MiB per immutable resource
export const MAX_PUSH_MUTATIONS = 50;
export const DEFAULT_PULL_LIMIT = 200;
export const MAX_PULL_LIMIT = 500;
export const PRESIGN_EXPIRES_SECONDS = 300;
export const MAX_MUTATION_PAYLOAD_BYTES = 512 * 1024;
export const MAX_BODY_BYTES = 4 * 1024 * 1024;

export const ALLOWED_ENTITY_TYPES = new Set<string>([
  "project",
  "project_registration",
  "article_content",
  "article_version",
  "article_management",
  "article_origin",
  "article_suggestion",
  "article_theme",
  "article_theme_version",
  "article_board",
  "material_content",
  "material_management",
  "material_source",
  "material_evidence_set",
  "material_theme",
  "publication_calendar",
  "calendar_event",
  "conversation",
  "conversation_message",
  "conversation_attachment",
  "conversation_notice",
  "conversation_notice_read",
  "resource_metadata",
  "image_host_config",
]);

export const STORAGE_MODES = {
  veinR2: "vein_r2",
  byodR2: "byod_r2",
  d1Inline: "d1_inline",
  metadataOnly: "metadata_only",
} as const;

export type StorageMode = (typeof STORAGE_MODES)[keyof typeof STORAGE_MODES];

export const BLOB_STORE_CAPABILITIES = {
  r2Presigned: "r2_presigned",
  r2Binding: "r2_binding",
  d1InlineBounded: "d1_inline_bounded",
} as const;

export type BlobStoreCapability =
  (typeof BLOB_STORE_CAPABILITIES)[keyof typeof BLOB_STORE_CAPABILITIES];

export const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
export const WORKSPACE_ID_PATTERN = /^[a-zA-Z0-9._-]{1,64}$/;
export const USER_PATH_SEGMENT_PATTERN = /^[a-zA-Z0-9_-]{1,64}$/;
export const DEVICE_ID_PATTERN = /^[a-zA-Z0-9._-]{1,128}$/;
export const ENTITY_ID_PATTERN = /^[^\x00-\x1f]{1,256}$/;
export const MUTATION_ID_PATTERN = /^[a-zA-Z0-9._:-]{8,128}$/;

export const R2_KEY_HASH_PREFIX_LENGTH = 16;

const MIME_EXTENSIONS: Record<string, string> = {
  "image/png": ".png",
  "image/jpeg": ".jpg",
  "image/webp": ".webp",
  "image/gif": ".gif",
  "image/svg+xml": ".svg",
  "image/avif": ".avif",
  "application/pdf": ".pdf",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
  "text/markdown": ".md",
  "application/markdown": ".md",
  "application/json": ".json",
  "text/plain": ".txt",
  "text/html": ".html",
  "audio/mpeg": ".mp3",
  "audio/wav": ".wav",
  "video/mp4": ".mp4",
};

export function extensionForMime(mimeType: string): string {
  const base = mimeType.split(";")[0]?.trim().toLowerCase() ?? "";
  return MIME_EXTENSIONS[base] ?? ".bin";
}

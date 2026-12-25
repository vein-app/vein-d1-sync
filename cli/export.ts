import { execFileSync } from "node:child_process";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";

interface ExportedEntity {
  entity_type: string;
  entity_id: string;
  revision: number;
  deleted_at: number | null;
  payload_json: string;
  updated_at: number;
}

interface ExportedBlob {
  resource_id: string;
  content_hex: string;
}

function queryD1Json<T>(dbName: string, sql: string, remote: boolean): T[] {
  const args = [
    "wrangler",
    "d1",
    "execute",
    dbName,
    remote ? "--remote" : "--local",
    "--json",
    "--command",
    sql,
  ];
  const output = execFileSync("npx", args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  const parsed = JSON.parse(output) as Array<{ results?: T[] }>;
  return parsed[0]?.results ?? [];
}

function sanitizeFilename(input: string, fallback: string): string {
  const cleaned = input.replace(/[<>:"/\\|?*\x00-\x1f]/g, "_").trim().slice(0, 80);
  return cleaned || fallback;
}

/**
 * Independent data-sovereignty export tool.
 * Reads directly from the user's Cloudflare D1 database via wrangler without requiring Vein auth.
 */
async function main() {
  const args = process.argv.slice(2);
  const dbName = args.find((a) => !a.startsWith("--")) ?? "vein-sync";
  const remote = args.includes("--remote");
  const outDir = process.env.VEIN_EXPORT_DIR ?? join(process.cwd(), "vein-export");

  const entities = queryD1Json<ExportedEntity>(
    dbName,
    "SELECT entity_type, entity_id, revision, deleted_at, payload_json, updated_at FROM sync_entities ORDER BY entity_type, entity_id",
    remote,
  );
  const blobs = queryD1Json<ExportedBlob>(
    dbName,
    "SELECT resource_id, hex(content_blob) AS content_hex FROM sync_resource_blobs",
    remote,
  );

  const blobMap = new Map<string, Buffer>();
  await mkdir(join(outDir, "articles"), { recursive: true });
  await mkdir(join(outDir, "materials"), { recursive: true });
  await mkdir(join(outDir, "conversations"), { recursive: true });
  await mkdir(join(outDir, "blobs"), { recursive: true });

  for (const blob of blobs) {
    const bytes = Buffer.from(blob.content_hex, "hex");
    blobMap.set(blob.resource_id, bytes);
    await writeFile(join(outDir, "blobs", blob.resource_id), bytes);
  }

  await writeFile(join(outDir, "entities.json"), JSON.stringify(entities, null, 2), "utf8");

  const versionsById = new Map<string, Record<string, unknown>>();
  for (const e of entities) {
    if (e.entity_type === "article_version") {
      versionsById.set(
        (JSON.parse(e.payload_json) as { id?: string }).id ?? e.entity_id,
        JSON.parse(e.payload_json) as Record<string, unknown>,
      );
    }
  }

  for (const e of entities) {
    if (e.deleted_at) continue;
    const payload = JSON.parse(e.payload_json) as Record<string, unknown>;
    if (e.entity_type === "article_content") {
      const version = versionsById.get(String(payload.current_version_id ?? ""));
      const title = String(version?.title ?? e.entity_id);
      const bodyId = String(version?.body_resource_id ?? "");
      const body = blobMap.get(bodyId)?.toString("utf8") ?? "";
      const filename = `${sanitizeFilename(title, e.entity_id)}-${e.entity_id.slice(0, 8)}.md`;
      await writeFile(join(outDir, "articles", filename), `# ${title}\n\n${body}\n`, "utf8");
    } else if (e.entity_type === "material_content") {
      const title = String(payload.title ?? e.entity_id);
      const bodyId = String(payload.body_resource_id ?? "");
      const body = blobMap.get(bodyId)?.toString("utf8") ?? "";
      const filename = `${sanitizeFilename(title, e.entity_id)}-${e.entity_id.slice(0, 8)}.md`;
      await writeFile(join(outDir, "materials", filename), `# ${title}\n\n${body}\n`, "utf8");
    }
  }

  console.log(
    `Exported ${entities.length} sync entities and ${blobs.length} inline resources to ${outDir}.`,
  );
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});

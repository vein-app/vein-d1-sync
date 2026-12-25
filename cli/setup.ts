import { execFileSync } from "node:child_process";
import { writeFile } from "node:fs/promises";
import { createInterface } from "node:readline/promises";
import { stdin, stdout } from "node:process";

/**
 * Interactive BYOD setup CLI:
 * 1. Creates a Cloudflare D1 database (or reuses an existing database ID).
 * 2. Writes wrangler.toml (first Vein handshake locks ownership automatically).
 * 3. Applies migrations/0001_init.sql to remote D1.
 * 4. Deploys the Worker via wrangler so the user can paste one URL into Vein.
 */
async function main() {
  const rl = createInterface({ input: stdin, output: stdout });
  try {
    const dbName = (
      process.env.VEIN_D1_NAME ??
      (await rl.question("Cloudflare D1 database name [vein-sync]: "))
    ).trim() || "vein-sync";

    let databaseId = (process.env.VEIN_D1_ID ?? "").trim();
    if (!databaseId) {
      const existing = (
        await rl.question("Existing D1 database_id (leave empty to create new): ")
      ).trim();
      if (existing) {
        databaseId = existing;
      } else {
        stdout.write(`Creating Cloudflare D1 database "${dbName}"...\n`);
        const output = execFileSync("npx", ["wrangler", "d1", "create", dbName], {
          encoding: "utf8",
        });
        const match = output.match(/database_id\s*=\s*"([0-9a-f-]{36})"/i);
        if (!match) {
          throw new Error("Could not parse database_id from wrangler output.");
        }
        databaseId = match[1];
      }
    }

    const r2Bucket = (
      process.env.VEIN_R2_BUCKET ??
      (await rl.question("Optional R2 bucket name (leave empty to use Vein R2 for large files): "))
    ).trim();

    const ownerLine = process.env.OWNER_USER_ID?.trim()
      ? `OWNER_USER_ID = "${process.env.OWNER_USER_ID.trim()}"\n`
      : "";

    const r2Block = r2Bucket
      ? `\n[[r2_buckets]]\nbinding = "BLOBS"\nbucket_name = "${r2Bucket}"\n`
      : "";

    const wranglerToml = `name = "vein-sync"
main = "src/index.ts"
compatibility_date = "2026-01-01"
compatibility_flags = ["global_fetch_strictly_public"]

[vars]
SYNC_MODE = "byod"
AUTH_JWT_ISSUER = "https://auth.angoren.com"
AUTH_JWKS_URL = "https://auth.angoren.com/api/auth/jwks"
${ownerLine}
[[d1_databases]]
binding = "DB"
database_name = "${dbName}"
database_id = "${databaseId}"
migrations_dir = "migrations"

[[durable_objects.bindings]]
name = "SYNC_HUB"
class_name = "SyncHub"

[[migrations]]
tag = "v1"
new_sqlite_classes = ["SyncHub"]
${r2Block}`;

    await writeFile("wrangler.toml", wranglerToml, "utf8");
    stdout.write("Wrote wrangler.toml.\nApplying D1 migrations...\n");
    execFileSync("npx", ["wrangler", "d1", "migrations", "apply", dbName, "--remote"], {
      stdio: "inherit",
    });

    const deployNow = (
      await rl.question("Deploy Worker to Cloudflare now? [Y/n]: ")
    ).trim().toLowerCase();
    if (deployNow === "" || deployNow === "y" || deployNow === "yes") {
      execFileSync("npx", ["wrangler", "deploy"], { stdio: "inherit" });
    }
    stdout.write("Done. Paste your Worker URL into Vein -> Settings -> Cloud Sync.\n");
  } finally {
    rl.close();
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});

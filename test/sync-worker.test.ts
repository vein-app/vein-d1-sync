import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { exportJWK, generateKeyPair, SignJWT, type JSONWebKeySet } from "jose";
import { getPlatformProxy, unstable_splitSqlQuery } from "wrangler";
import { createSyncApp } from "../src/app";
import {
  MAX_INLINE_BLOB_BYTES,
  SYNC_AUDIENCE_PREFIX,
  SYNC_PROTOCOL_VERSION,
} from "../src/constants";
import type { Env } from "../src/types";

function sha256(content: string | Uint8Array): string {
  return createHash("sha256").update(content).digest("hex");
}

async function createTestHarness(
  t: test.TestContext,
  options: { mode?: "byod" | "official"; ownerUserId?: string; shards?: number } = {},
) {
  const dir = await mkdtemp(join(tmpdir(), "vein-d1-sync-test-"));
  const shardCount = options.shards ?? 1;
  const d1Databases =
    options.mode === "official"
      ? Array.from({ length: shardCount }, (_, idx) => ({
          binding: `DB_SHARD_${idx}`,
          database_name: `shard_${idx}`,
          database_id: randomUUID(),
        }))
      : [
          {
            binding: "DB",
            database_name: "byod_db",
            database_id: randomUUID(),
          },
        ];

  const configPath = join(dir, "wrangler.json");
  await writeFile(
    configPath,
    JSON.stringify({
      name: "vein-sync-test",
      compatibility_date: "2026-01-01",
      d1_databases: d1Databases,
    }),
  );

  const platform = await getPlatformProxy<Env>({ configPath, persist: false });
  t.after(async () => {
    await platform.dispose();
    await rm(dir, { recursive: true, force: true });
  });

  const migrationSql = await readFile("migrations/0001_init.sql", "utf8");
  const statements = unstable_splitSqlQuery(migrationSql);
  const dbs: D1Database[] =
    options.mode === "official"
      ? Array.from({ length: shardCount }, (_, idx) => {
          const db = platform.env[`DB_SHARD_${idx}` as keyof Env] as D1Database;
          return db;
        })
      : [platform.env.DB!];

  for (const db of dbs) {
    for (const stmt of statements) {
      await db.prepare(stmt).run();
    }
  }

  const { privateKey, publicKey } = await generateKeyPair("EdDSA", { crv: "Ed25519" });
  const jwk = await exportJWK(publicKey);
  jwk.kid = "test-key-1";
  jwk.alg = "EdDSA";
  const jwks: JSONWebKeySet = { keys: [jwk] };
  const issuer = "https://auth.angoren.com";
  const origin =
    options.mode === "official"
      ? "https://sync.angoren.com"
      : "https://my-vein.alice.workers.dev";

  const env: Env = {
    ...platform.env,
    SYNC_MODE: options.mode ?? "byod",
    OWNER_USER_ID: options.ownerUserId ?? "user_alice",
    AUTH_JWT_ISSUER: issuer,
    SYNC_PUBLIC_ORIGIN: origin,
    TEST_LOCAL_JWKS: jwks,
  };

  const signToken = async (
    sub: string,
    targetOrigin = origin,
    scope = "sync",
  ) => {
    return new SignJWT({ scope })
      .setProtectedHeader({ alg: "EdDSA", kid: "test-key-1" })
      .setIssuer(issuer)
      .setSubject(sub)
      .setAudience(`${SYNC_AUDIENCE_PREFIX}${targetOrigin}`)
      .setIssuedAt()
      .setExpirationTime("15m")
      .sign(privateKey);
  };

  const app = createSyncApp();
  const req = async (
    path: string,
    init: RequestInit & { token?: string; deviceId?: string; workspaceId?: string } = {},
  ) => {
    const headers = new Headers(init.headers);
    if (init.token) headers.set("authorization", `Bearer ${init.token}`);
    if (!headers.has("x-vein-sync-protocol")) {
      headers.set("x-vein-sync-protocol", String(SYNC_PROTOCOL_VERSION));
    }
    headers.set("x-vein-device-id", init.deviceId ?? "macbook-1");
    headers.set("x-vein-workspace-id", init.workspaceId ?? "default");
    return app.request(`${origin}${path}`, { ...init, headers }, env);
  };

  return { app, env, dbs, origin, signToken, req };
}

test("BYOD handshake, audience isolation, owner check, atomic CAS, idempotent retries, and pull pagination", async (t) => {
  const h = await createTestHarness(t, { mode: "byod", ownerUserId: "user_alice" });
  const aliceToken = await h.signToken("user_alice");
  const bobToken = await h.signToken("user_bob");
  const wrongAudToken = await h.signToken("user_alice", "https://sync.angoren.com");

  // 1. Rejects wrong audience (prevents cross-origin replay) and wrong BYOD owner.
  assert.equal((await h.req("/v1/sync/handshake", { token: wrongAudToken })).status, 401);
  assert.equal((await h.req("/v1/sync/handshake", { token: bobToken })).status, 403);

  // 2. Handshake succeeds for owner.
  const hs = await h.req("/v1/sync/handshake", { token: aliceToken });
  assert.equal(hs.status, 200);
  const hsJson = (await hs.json()) as {
    mode: string;
    latest_seq: number;
    capabilities: { blob_store: string };
  };
  assert.equal(hsJson.mode, "byod");
  assert.equal(hsJson.latest_seq, 0);
  assert.equal(hsJson.capabilities.blob_store, "d1_inline_bounded");

  // 3. Inline blob SHA-256 verification and upload.
  const bodyMarkdown = "# Morning Espresso\n\nFirst shot of the day.";
  const bodyId = sha256(bodyMarkdown);

  // Pushing metadata before uploading required resource fails with 409 MISSING_RESOURCES.
  const pushMissingRes = await h.req("/v1/sync/push", {
    method: "POST",
    token: aliceToken,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      mutations: [
        {
          mutation_id: "mut-create-v1",
          entity_type: "content_version",
          entity_id: "cnt-1:1",
          op: "upsert",
          base_revision: 0,
          required_resources: [bodyId],
          payload_json: JSON.stringify({ id: "ver-1", content_id: "cnt-1", revision: 1, body_resource_id: bodyId }),
        },
      ],
    }),
  });
  assert.equal(pushMissingRes.status, 409);

  // Wrong digest is rejected.
  const badDigest = await h.req(`/v1/blobs/${bodyId}`, {
    method: "PUT",
    token: aliceToken,
    headers: { "content-type": "text/markdown" },
    body: "tampered content",
  });
  assert.equal(badDigest.status, 400);

  // Oversized inline blob is rejected with 413.
  const huge = new Uint8Array(MAX_INLINE_BLOB_BYTES + 1);
  const hugeId = sha256(huge);
  const tooBig = await h.req(`/v1/blobs/${hugeId}`, {
    method: "PUT",
    token: aliceToken,
    headers: { "content-type": "text/plain" },
    body: huge,
  });
  assert.equal(tooBig.status, 413);

  // Valid inline blob upload + download round-trip.
  const putOk = await h.req(`/v1/blobs/${bodyId}`, {
    method: "PUT",
    token: aliceToken,
    headers: { "content-type": "text/markdown" },
    body: bodyMarkdown,
  });
  assert.equal(putOk.status, 200);

  const gotBlob = await h.req(`/v1/blobs/${bodyId}`, { token: aliceToken });
  assert.equal(gotBlob.status, 200);
  assert.equal(await gotBlob.text(), bodyMarkdown);

  // Hybrid vein_r2 external registration works for large files on BYOD D1.
  const pdfId = sha256("fake-pdf-bytes");
  const regOk = await h.req("/v1/blobs/register", {
    method: "POST",
    token: aliceToken,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      resource_id: pdfId,
      byte_size: 2_000_000,
      storage_mode: "vein_r2",
      object_key: `user_alice/default/${pdfId.slice(0, 16)}.pdf`,
    }),
  });
  assert.equal(regOk.status, 200);

  // 4. Push content (create) + content_management (dual revision line!) + thread_message.
  const push1 = await h.req("/v1/sync/push", {
    method: "POST",
    token: aliceToken,
    deviceId: "macbook-1",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      mutations: [
        {
          mutation_id: "mut-cnt-1",
          entity_type: "content",
          entity_id: "cnt-1",
          op: "upsert",
          base_revision: 0,
          required_resources: [bodyId],
          payload_json: JSON.stringify({
            id: "cnt-1",
            media_kind: "document",
            title: "First draft",
            word_count: 10,
            body_resource_id: bodyId,
            document: { current_version_id: "ver-1", summary: "" },
          }),
        },
        {
          mutation_id: "mut-cnt-mgmt-1",
          entity_type: "content_management",
          entity_id: "cnt-1",
          op: "upsert",
          base_revision: 0,
          required_resources: [],
          payload_json: JSON.stringify({ project_id: "prj-1", management_state: "active" }),
        },
        {
          mutation_id: "mut-thread-msg-1",
          entity_type: "thread_message",
          entity_id: "thread-1:msg-1",
          op: "upsert",
          base_revision: 0,
          required_resources: [pdfId],
          payload_json: JSON.stringify({ role: "user", text: "Check attached PDF", attachment_resource_id: pdfId }),
        },
      ],
    }),
  });
  assert.equal(push1.status, 200);
  const push1Json = (await push1.json()) as {
    results: Array<{ mutation_id: string; status: string; committed_revision?: number }>;
    next_cursor?: unknown;
  };
  // Push response MUST NOT contain next_cursor.
  assert.equal(push1Json.next_cursor, undefined);
  assert.equal(push1Json.results.length, 3);
  for (const r of push1Json.results) {
    assert.equal(r.status, "applied");
    assert.equal(r.committed_revision, 1);
  }

  // 5. Device B updates content (rev 1 -> 2), then Device A tries stale rev 1 -> conflict!
  const push2 = await h.req("/v1/sync/push", {
    method: "POST",
    token: aliceToken,
    deviceId: "iphone-1",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      mutations: [
        {
          mutation_id: "mut-cnt-2-iphone",
          entity_type: "content",
          entity_id: "cnt-1",
          op: "upsert",
          base_revision: 1,
          required_resources: [bodyId],
          payload_json: JSON.stringify({ document: { current_version_id: "ver-2-iphone" }, word_count: 20 }),
        },
      ],
    }),
  });
  const push2Json = (await push2.json()) as {
    results: Array<{ status: string; committed_revision?: number }>;
  };
  assert.equal(push2Json.results[0].status, "applied");
  assert.equal(push2Json.results[0].committed_revision, 2);

  // Network timeout retry of Device A's ORIGINAL mutation (mut-cnt-1) AFTER rev 2 exists
  // MUST still return the original 'applied' receipt (rev 1), NOT a false conflict!
  const retryOriginal = await h.req("/v1/sync/push", {
    method: "POST",
    token: aliceToken,
    deviceId: "macbook-1",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      mutations: [
        {
          mutation_id: "mut-cnt-1",
          entity_type: "content",
          entity_id: "cnt-1",
          op: "upsert",
          base_revision: 0,
          required_resources: [bodyId],
          payload_json: JSON.stringify({
            id: "cnt-1",
            media_kind: "document",
            title: "First draft",
            word_count: 10,
            body_resource_id: bodyId,
            document: { current_version_id: "ver-1", summary: "" },
          }),
        },
      ],
    }),
  });
  const retryJson = (await retryOriginal.json()) as {
    results: Array<{ status: string; committed_revision?: number }>;
  };
  assert.equal(retryJson.results[0].status, "applied");
  assert.equal(retryJson.results[0].committed_revision, 1);

  // Genuine stale concurrent write from Device A (new mutation_id, base_revision = 1) -> conflict with server_record!
  const conflictPush = await h.req("/v1/sync/push", {
    method: "POST",
    token: aliceToken,
    deviceId: "macbook-1",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      mutations: [
        {
          mutation_id: "mut-cnt-2-macbook",
          entity_type: "content",
          entity_id: "cnt-1",
          op: "upsert",
          base_revision: 1,
          required_resources: [bodyId],
          payload_json: JSON.stringify({ document: { current_version_id: "ver-2-macbook" }, word_count: 25 }),
        },
      ],
    }),
  });
  const conflictJson = (await conflictPush.json()) as {
    results: Array<{
      status: string;
      server_record: { revision: number; payload_json: string };
    }>;
  };
  assert.equal(conflictJson.results[0].status, "conflict");
  assert.equal(conflictJson.results[0].server_record.revision, 2);
  assert.ok(conflictJson.results[0].server_record.payload_json.includes("ver-2-iphone"));

  // Meanwhile, Device A updating content_management (rev 1 -> 2) succeeds with ZERO false conflict!
  const mgmtPush = await h.req("/v1/sync/push", {
    method: "POST",
    token: aliceToken,
    deviceId: "macbook-1",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      mutations: [
        {
          mutation_id: "mut-cnt-mgmt-2",
          entity_type: "content_management",
          entity_id: "cnt-1",
          op: "upsert",
          base_revision: 1,
          required_resources: [],
          payload_json: JSON.stringify({ project_id: "prj-2", management_state: "archived" }),
        },
      ],
    }),
  });
  assert.equal(
    ((await mgmtPush.json()) as { results: Array<{ status: string }> }).results[0].status,
    "applied",
  );

  // 6. Paginated Pull returns all compacted latest entities with zero skips and includes resource descriptors.
  const page1 = await h.req("/v1/sync/pull?cursor=0&limit=2", { token: aliceToken });
  assert.equal(page1.status, 200);
  const p1 = (await page1.json()) as {
    changes: Array<{ entity_type: string; entity_id: string; sync_seq: number }>;
    resources: Record<string, { storage_mode: string }>;
    next_cursor: number;
    has_more: boolean;
  };
  assert.equal(p1.changes.length, 2);
  assert.equal(p1.has_more, true);

  const page2 = await h.req(`/v1/sync/pull?cursor=${p1.next_cursor}&limit=2`, {
    token: aliceToken,
  });
  const p2 = (await page2.json()) as {
    changes: Array<{ entity_type: string; entity_id: string; sync_seq: number }>;
    resources: Record<string, { storage_mode: string }>;
    next_cursor: number;
    has_more: boolean;
  };
  assert.equal(p2.changes.length, 1);
  assert.equal(p2.has_more, false);

  const allKeys = new Set(
    [...p1.changes, ...p2.changes].map((c) => `${c.entity_type}:${c.entity_id}`),
  );
  assert.deepEqual(
    allKeys,
    new Set([
      "content:cnt-1",
      "content_management:cnt-1",
      "thread_message:thread-1:msg-1",
    ]),
  );
  const allResources = { ...p1.resources, ...p2.resources };
  assert.equal(allResources[pdfId]?.storage_mode, "vein_r2");

  // 7. Stale cursor below min_valid_seq returns 410 CURSOR_EXPIRED.
  await h.dbs[0]
    .prepare("UPDATE sync_workspaces SET min_valid_seq = 100 WHERE user_id = 'user_alice'")
    .run();
  const expired = await h.req("/v1/sync/pull?cursor=1&limit=10", { token: aliceToken });
  assert.equal(expired.status, 410);
});

test("Official sharded mode isolates multiple users across static D1 shards", async (t) => {
  const h = await createTestHarness(t, { mode: "official", shards: 4 });
  const aliceToken = await h.signToken("user_alice");
  const bobToken = await h.signToken("user_bob");

  const alicePush = await h.req("/v1/sync/push", {
    method: "POST",
    token: aliceToken,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      mutations: [
        {
          mutation_id: "mut-alice-proj-1",
          entity_type: "project",
          entity_id: "prj-shared-id",
          op: "upsert",
          base_revision: 0,
          required_resources: [],
          payload_json: JSON.stringify({ name: "Alice Project" }),
        },
      ],
    }),
  });
  assert.equal(alicePush.status, 200);

  // Bob pulling sees 0 changes (complete tenant isolation).
  const bobPull = await h.req("/v1/sync/pull?cursor=0&limit=50", { token: bobToken });
  assert.equal(bobPull.status, 200);
  const bobJson = (await bobPull.json()) as { changes: unknown[] };
  assert.equal(bobJson.changes.length, 0);

  // Alice pulling sees her project.
  const alicePull = await h.req("/v1/sync/pull?cursor=0&limit=50", { token: aliceToken });
  const aliceJson = (await alicePull.json()) as {
    changes: Array<{ entity_id: string; payload_json: string }>;
  };
  assert.equal(aliceJson.changes.length, 1);
  assert.ok(aliceJson.changes[0].payload_json.includes("Alice Project"));
});

test("BYOD mode without OWNER_USER_ID locks automatically to first handshake user", async (t) => {
  const h = await createTestHarness(t, { mode: "byod", ownerUserId: "" });
  const aliceToken = await h.signToken("user_alice");
  const bobToken = await h.signToken("user_bob");

  // Unclaimed endpoint rejects non-handshake calls.
  const unclaimedPull = await h.req("/v1/sync/pull?cursor=0&limit=10", { token: bobToken });
  assert.equal(unclaimedPull.status, 403);

  // First handshake claims ownership atomically for Alice.
  const aliceHandshake = await h.req("/v1/sync/handshake", { token: aliceToken });
  assert.equal(aliceHandshake.status, 200);

  // Bob is permanently rejected on handshake and pull.
  const bobHandshake = await h.req("/v1/sync/handshake", { token: bobToken });
  assert.equal(bobHandshake.status, 403);
  const bobPull = await h.req("/v1/sync/pull?cursor=0&limit=10", { token: bobToken });
  assert.equal(bobPull.status, 403);

  // Alice can pull freely.
  const alicePull = await h.req("/v1/sync/pull?cursor=0&limit=10", { token: aliceToken });
  assert.equal(alicePull.status, 200);
});

test("Push triggers SyncHub Durable Object broadcast with latest_seq and originDeviceId", async (t) => {
  const h = await createTestHarness(t, { mode: "byod", ownerUserId: "user_alice" });
  const broadcasts: Array<{ hubName: string; latestSeq: number; originDeviceId: string }> = [];
  h.env.SYNC_HUB = {
    getByName(name: string) {
      return {
        async broadcast(latestSeq: number, originDeviceId: string) {
          broadcasts.push({ hubName: name, latestSeq, originDeviceId });
        },
        async fetch() {
          return new Response("ok");
        },
      };
    },
  } as unknown as Env["SYNC_HUB"];

  const aliceToken = await h.signToken("user_alice");
  const hs = await h.req("/v1/sync/handshake", { token: aliceToken });
  assert.equal(hs.status, 200);
  const hsJson = (await hs.json()) as { capabilities: { realtime: boolean } };
  assert.equal(hsJson.capabilities.realtime, true);

  const pushRes = await h.req("/v1/sync/push", {
    method: "POST",
    token: aliceToken,
    deviceId: "macbook-pro",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      mutations: [
        {
          mutation_id: "mut-broadcast-1",
          entity_type: "project",
          entity_id: "prj-broadcast",
          op: "upsert",
          base_revision: 0,
          required_resources: [],
          payload_json: JSON.stringify({ name: "Broadcast Test" }),
        },
      ],
    }),
  });
  assert.equal(pushRes.status, 200);
  assert.equal(broadcasts.length, 1);
  assert.equal(broadcasts[0].hubName, `${sha256("user_alice")}:default`);
  assert.equal(broadcasts[0].latestSeq, 1);
  assert.equal(broadcasts[0].originDeviceId, "macbook-pro");
});

test("R2-bound endpoint routes small text to D1 (readable in v_contents) and binaries to short R2 keys", async (t) => {
  const h = await createTestHarness(t, { mode: "official" });
  const r2Objects = new Map<string, { bytes: Uint8Array; contentType?: string }>();
  h.env.BLOBS = {
    async put(key: string, value: ArrayBuffer | Uint8Array, opts?: { httpMetadata?: { contentType?: string } }) {
      const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
      r2Objects.set(key, { bytes, contentType: opts?.httpMetadata?.contentType });
      return { key, size: bytes.byteLength };
    },
    async get(key: string) {
      const found = r2Objects.get(key);
      if (!found) return null;
      return { body: new Response(found.bytes).body, size: found.bytes.byteLength };
    },
    async head(key: string) {
      const found = r2Objects.get(key);
      if (!found) return null;
      return { key, size: found.bytes.byteLength };
    },
  } as unknown as Env["BLOBS"];

  const aliceToken = await h.signToken("user_alice");
  const bodyMarkdown = "# 我很厉害\n\n测试正文内容。";
  const bodyId = sha256(bodyMarkdown);
  const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);
  const pngId = sha256(pngBytes);

  // Check classifies text as inline_resources and binary as R2 upload_required.
  const checkRes = await h.req("/v1/blobs/check", {
    method: "POST",
    token: aliceToken,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      resources: [
        { resource_id: bodyId, byte_size: Buffer.byteLength(bodyMarkdown), mime_type: "text/markdown" },
        { resource_id: pngId, byte_size: pngBytes.byteLength, mime_type: "image/png" },
      ],
    }),
  });
  assert.equal(checkRes.status, 200);
  const checkJson = (await checkRes.json()) as {
    upload_required: string[];
    inline_resources: string[];
    metadata_only: string[];
  };
  assert.deepEqual(checkJson.upload_required, [bodyId, pngId]);
  assert.deepEqual(checkJson.inline_resources, [bodyId]);
  assert.deepEqual(checkJson.metadata_only, []);

  // Upload Markdown -> lands in D1 inline, NOT R2.
  const putMd = await h.req(`/v1/blobs/${bodyId}`, {
    method: "PUT",
    token: aliceToken,
    headers: { "content-type": "text/markdown; charset=utf-8" },
    body: bodyMarkdown,
  });
  assert.equal(putMd.status, 200);
  const putMdJson = (await putMd.json()) as { storage_mode: string };
  assert.equal(putMdJson.storage_mode, "d1_inline");
  assert.equal(r2Objects.size, 0);

  // Upload PNG -> lands in R2 under short readable key user_alice/default/<16-hex>.png.
  const putPng = await h.req(`/v1/blobs/${pngId}`, {
    method: "PUT",
    token: aliceToken,
    headers: { "content-type": "image/png" },
    body: pngBytes,
  });
  assert.equal(putPng.status, 200);
  const putPngJson = (await putPng.json()) as { storage_mode: string; object_key: string };
  const expectedKey = `user_alice/default/${pngId.slice(0, 16)}.png`;
  assert.equal(putPngJson.storage_mode, "vein_r2");
  assert.equal(putPngJson.object_key, expectedKey);
  assert.equal(r2Objects.get(expectedKey)?.contentType, "image/png");

  // Push content_version + content and verify v_contents renders title + body_markdown.
  const pushRes = await h.req("/v1/sync/push", {
    method: "POST",
    token: aliceToken,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      mutations: [
        {
          mutation_id: "mut-cnt-ver-1",
          entity_type: "content_version",
          entity_id: "cnt-readable:1",
          op: "upsert",
          base_revision: 0,
          required_resources: [bodyId],
          payload_json: JSON.stringify({
            id: "ver-readable-1",
            content_id: "cnt-readable",
            revision: 1,
            title: "我很厉害",
            summary: "短文摘要",
            body_resource_id: bodyId,
          }),
        },
        {
          mutation_id: "mut-cnt-readable-1",
          entity_type: "content",
          entity_id: "cnt-readable",
          op: "upsert",
          base_revision: 0,
          required_resources: [bodyId],
          payload_json: JSON.stringify({
            id: "cnt-readable",
            media_kind: "document",
            title: "我很厉害",
            body_resource_id: bodyId,
            current_revision: 1,
            word_count: 12,
            document: {
              current_version_id: "ver-readable-1",
              summary: "短文摘要",
            },
          }),
        },
      ],
    }),
  });
  assert.equal(pushRes.status, 200);

  const row = await h.dbs[0]
    .prepare(`SELECT media_kind, title, summary, word_count, body_markdown FROM v_contents WHERE content_id = ?`)
    .bind("cnt-readable")
    .first<{ media_kind: string; title: string; summary: string; word_count: number; body_markdown: string }>();
  assert.equal(row?.media_kind, "document");
  assert.equal(row?.title, "我很厉害");
  assert.equal(row?.summary, "短文摘要");
  assert.equal(row?.word_count, 12);
  assert.equal(row?.body_markdown, bodyMarkdown);

  // Downloading PNG from R2 returns exact bytes.
  const gotPng = await h.req(`/v1/blobs/${pngId}`, { token: aliceToken });
  assert.equal(gotPng.status, 200);
  assert.deepEqual(new Uint8Array(await gotPng.arrayBuffer()), pngBytes);
});

test("Supports tag and tag_item push, pull, concurrent membership writes, and tombstones", async (t) => {
  const h = await createTestHarness(t, { mode: "byod", ownerUserId: "user_alice" });
  const aliceToken = await h.signToken("user_alice");

  const pushTag = await h.req("/v1/sync/push", {
    method: "POST",
    token: aliceToken,
    deviceId: "macbook-1",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      mutations: [
        {
          mutation_id: "mut-tag-create-1",
          entity_type: "tag",
          entity_id: "tag_coffee",
          op: "upsert",
          base_revision: 0,
          required_resources: [],
          payload_json: JSON.stringify({
            id: "tag_coffee",
            parent_id: "",
            name: "Coffee Column",
            pinned: 1,
            ordinal: 1,
            sort_mode: "manual",
            revision: 1,
            created_at: 1000,
            updated_at: 1000,
            deleted_at: null,
          }),
        },
        {
          mutation_id: "mut-tag-item-1",
          entity_type: "tag_item",
          entity_id: "tag_coffee:draft:art_1",
          op: "upsert",
          base_revision: 0,
          required_resources: [],
          payload_json: JSON.stringify({
            tag_id: "tag_coffee",
            item_kind: "draft",
            item_id: "art_1",
            ordinal: 1,
            added_at: 1000,
            updated_at: 1000,
            deleted_at: null,
          }),
        },
      ],
    }),
  });
  assert.equal(pushTag.status, 200);
  const pushTagJson = (await pushTag.json()) as {
    results: Array<{ status: string; committed_revision?: number }>;
  };
  assert.equal(pushTagJson.results[0].status, "applied");
  assert.equal(pushTagJson.results[1].status, "applied");

  // Second device concurrently adds another item to the same tag with zero conflict.
  const pushConcurrentItem = await h.req("/v1/sync/push", {
    method: "POST",
    token: aliceToken,
    deviceId: "macbook-2",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      mutations: [
        {
          mutation_id: "mut-tag-item-2",
          entity_type: "tag_item",
          entity_id: "tag_coffee:material:mat_1",
          op: "upsert",
          base_revision: 0,
          required_resources: [],
          payload_json: JSON.stringify({
            tag_id: "tag_coffee",
            item_kind: "material",
            item_id: "mat_1",
            ordinal: 2,
            added_at: 1100,
            updated_at: 1100,
            deleted_at: null,
          }),
        },
      ],
    }),
  });
  assert.equal(pushConcurrentItem.status, 200);
  const pushConcurrentJson = (await pushConcurrentItem.json()) as {
    results: Array<{ status: string }>;
  };
  assert.equal(pushConcurrentJson.results[0].status, "applied");

  // Delete tombstone on tag_item succeeds cleanly.
  const deleteItem = await h.req("/v1/sync/push", {
    method: "POST",
    token: aliceToken,
    deviceId: "macbook-1",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      mutations: [
        {
          mutation_id: "mut-tag-item-1-del",
          entity_type: "tag_item",
          entity_id: "tag_coffee:draft:art_1",
          op: "delete",
          base_revision: 1,
          deleted_at: 2000,
          required_resources: [],
          payload_json: JSON.stringify({
            tag_id: "tag_coffee",
            item_kind: "draft",
            item_id: "art_1",
            ordinal: 1,
            added_at: 1000,
            updated_at: 2000,
            deleted_at: 2000,
          }),
        },
      ],
    }),
  });
  assert.equal(deleteItem.status, 200);

  const pullRes = await h.req("/v1/sync/pull?cursor=0&limit=50", { token: aliceToken });
  assert.equal(pullRes.status, 200);
  const pullJson = (await pullRes.json()) as {
    changes: Array<{ entity_type: string; entity_id: string; deleted_at: number | null }>;
  };
  const byKey = new Map(pullJson.changes.map((c) => [`${c.entity_type}:${c.entity_id}`, c]));
  assert.equal(byKey.has("tag:tag_coffee"), true);
  assert.equal(byKey.get("tag_item:tag_coffee:draft:art_1")?.deleted_at, 2000);
  assert.equal(byKey.get("tag_item:tag_coffee:material:mat_1")?.deleted_at, null);
});

test("Pull persists and returns required_resources for nested media, extracted text, and embedded Markdown images", async (t) => {
  const h = await createTestHarness(t, { mode: "official" });
  const r2Objects = new Map<string, Uint8Array>();
  h.env.BLOBS = {
    async put(key: string, value: ArrayBuffer | Uint8Array) {
      const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
      r2Objects.set(key, bytes);
      return { key, size: bytes.byteLength };
    },
    async get(key: string) {
      const found = r2Objects.get(key);
      if (!found) return null;
      return { body: new Response(found).body, size: found.byteLength };
    },
    async head(key: string) {
      const found = r2Objects.get(key);
      if (!found) return null;
      return { key, size: found.byteLength };
    },
  } as unknown as Env["BLOBS"];

  const aliceToken = await h.signToken("user_alice");
  const bobToken = await h.signToken("user_bob");

  // 1. Legacy protocol v1 is rejected with 426 SCHEMA_MISMATCH.
  const v1Res = await h.req("/v1/sync/handshake", {
    token: aliceToken,
    headers: { "x-vein-sync-protocol": "1" },
  });
  assert.equal(v1Res.status, 426);

  // 2. Upload media image, PDF + extracted text, and an indirect embedded Markdown image.
  const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 1, 2, 3, 4]);
  const pngId = sha256(pngBytes);
  const embeddedBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 5, 6, 7, 8]);
  const embeddedId = sha256(embeddedBytes);
  const pdfBytes = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37]);
  const pdfId = sha256(pdfBytes);
  const extractedText = "Extracted PDF text for search";
  const extractedTextId = sha256(extractedText);
  const docBody = `# Illustrated Note\n\n![cover](impact-asset://${embeddedId})\n`;
  const docBodyId = sha256(docBody);

  for (const [id, contentType, body] of [
    [pngId, "image/png", pngBytes],
    [embeddedId, "image/png", embeddedBytes],
    [pdfId, "application/pdf", pdfBytes],
    [extractedTextId, "text/plain", extractedText],
    [docBodyId, "text/markdown", docBody],
  ] as const) {
    const put = await h.req(`/v1/blobs/${id}`, {
      method: "PUT",
      token: aliceToken,
      headers: { "content-type": contentType },
      body,
    });
    assert.equal(put.status, 200);
  }

  // 3. Push image content (nested media.resource_id), PDF content (nested media.resource_id + text_resource_id),
  //    and document content whose required_resources includes embeddedId (not present anywhere in payload_json).
  const push = await h.req("/v1/sync/push", {
    method: "POST",
    token: aliceToken,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      mutations: [
        {
          mutation_id: "mut-img-content-1",
          entity_type: "content",
          entity_id: "cnt-img-1",
          op: "upsert",
          base_revision: 0,
          required_resources: [pngId, pngId],
          payload_json: JSON.stringify({
            id: "cnt-img-1",
            media_kind: "image",
            title: "Morning Market",
            body_resource_id: "",
            media: {
              resource_id: pngId,
              mime: "image/png",
              size: pngBytes.byteLength,
              text_resource_id: "",
            },
          }),
        },
        {
          mutation_id: "mut-pdf-content-1",
          entity_type: "content",
          entity_id: "cnt-pdf-1",
          op: "upsert",
          base_revision: 0,
          required_resources: [pdfId, extractedTextId],
          payload_json: JSON.stringify({
            id: "cnt-pdf-1",
            media_kind: "file",
            title: "Interview.pdf",
            body_resource_id: "",
            media: {
              resource_id: pdfId,
              mime: "application/pdf",
              size: pdfBytes.byteLength,
              text_resource_id: extractedTextId,
            },
          }),
        },
        {
          mutation_id: "mut-doc-embedded-1",
          entity_type: "content",
          entity_id: "cnt-doc-1",
          op: "upsert",
          base_revision: 0,
          required_resources: [docBodyId, embeddedId],
          payload_json: JSON.stringify({
            id: "cnt-doc-1",
            media_kind: "document",
            title: "Illustrated Note",
            body_resource_id: docBodyId,
            document: { current_version_id: "ver-1", summary: "" },
          }),
        },
      ],
    }),
  });
  assert.equal(push.status, 200);

  // 4. Pull returns exact required_resources on every change and resolves ALL 5 descriptors in page.resources.
  const pull = await h.req("/v1/sync/pull?cursor=0&limit=50", { token: aliceToken });
  assert.equal(pull.status, 200);
  const pullJson = (await pull.json()) as {
    changes: Array<{ entity_id: string; required_resources: string[] }>;
    resources: Record<string, { resource_id: string; storage_mode: string; object_key: string }>;
  };
  const byId = new Map(pullJson.changes.map((c) => [c.entity_id, c]));
  assert.deepEqual(byId.get("cnt-img-1")?.required_resources, [pngId]);
  assert.deepEqual(
    byId.get("cnt-pdf-1")?.required_resources,
    [pdfId, extractedTextId].sort(),
  );
  assert.deepEqual(
    byId.get("cnt-doc-1")?.required_resources,
    [docBodyId, embeddedId].sort(),
  );
  assert.equal(pullJson.resources[pngId]?.storage_mode, "vein_r2");
  assert.equal(pullJson.resources[embeddedId]?.storage_mode, "vein_r2");
  assert.equal(pullJson.resources[pdfId]?.storage_mode, "vein_r2");
  assert.equal(pullJson.resources[extractedTextId]?.storage_mode, "d1_inline");
  assert.equal(pullJson.resources[docBodyId]?.storage_mode, "d1_inline");

  // 5. POST /v1/blobs/descriptors returns owned descriptors, omits unknown IDs, enforces tenant isolation & validation.
  const missingId = sha256("never-uploaded");
  const descRes = await h.req("/v1/blobs/descriptors", {
    method: "POST",
    token: aliceToken,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ resource_ids: [pngId, extractedTextId, missingId] }),
  });
  assert.equal(descRes.status, 200);
  const descJson = (await descRes.json()) as {
    descriptors: Record<string, { resource_id: string; storage_mode: string; object_key: string }>;
  };
  assert.equal(descJson.descriptors[pngId]?.storage_mode, "vein_r2");
  assert.equal(descJson.descriptors[extractedTextId]?.storage_mode, "d1_inline");
  assert.equal(descJson.descriptors[missingId], undefined);

  const bobDescRes = await h.req("/v1/blobs/descriptors", {
    method: "POST",
    token: bobToken,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ resource_ids: [pngId] }),
  });
  assert.equal(bobDescRes.status, 200);
  const bobDescJson = (await bobDescRes.json()) as { descriptors: Record<string, unknown> };
  assert.deepEqual(bobDescJson.descriptors, {});

  const invalidDescRes = await h.req("/v1/blobs/descriptors", {
    method: "POST",
    token: aliceToken,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ resource_ids: ["not-a-sha256"] }),
  });
  assert.equal(invalidDescRes.status, 400);
});

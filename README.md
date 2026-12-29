# vein-d1-sync

Open-source Cloudflare D1 (and optional R2) multi-device sync Worker and CLI for **Vein** ([vein-app/vein](https://github.com/vein-app/vein)).

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/vein-app/vein-d1-sync)

- **Official Vein account required**: uses short-lived EdDSA JWTs issued by `https://auth.angoren.com` bound exclusively to your Worker origin (`aud = urn:vein:sync:<your-origin>`).
- **Zero-config BYOD**: click **Deploy to Cloudflare** or run `npm run setup`, then paste the single Worker `https://` origin into Vein.
- **Automatic owner lock**: the first Vein account to handshake atomically locks the D1 instance (or pre-lock with `OWNER_USER_ID` in `wrangler.toml`).
- **No credit card required**: free Cloudflare D1 stores all entities and text/JSON resources up to 512 KiB; larger attachments automatically use your own R2 bucket if bound (`BLOBS`), or overflow to Vein Private R2 otherwise.
- **Independent export**: dump all Markdown articles, materials, and resources directly from your D1 without Vein login.

## Quick Start (CLI)

```bash
npm install
npm run setup
```

Then sign in to your Vein account and open **Vein → Settings → Cloud services → Cloud sync → Self-hosted Cloudflare D1** and paste your Worker URL (origin only, e.g. `https://vein-sync.your-name.workers.dev`).

## Independent Data Export

```bash
npm run export -- vein-sync --remote
```

Full documentation: [Self-Hosting Sync Docs (EN)](https://vein.angoren.com/docs/#sync-worker) · [自建云同步文档（中文）](https://vein.angoren.com/zh/docs/#sync-worker)

## Related Repositories

- [**vein-app/vein**](https://github.com/vein-app/vein) — Vein desktop app for Apple silicon Macs (`.dmg` releases and issue tracker)
- [**vein-app/vein-image-host**](https://github.com/vein-app/vein-image-host) — Self-hosted Cloudflare R2 image hosting Worker for Vein
- [**Vein Website**](https://vein.angoren.com/) · [**Philosophy**](https://vein.angoren.com/philosophy/) · [**Security Policy**](https://github.com/vein-app/.github/blob/main/SECURITY.md)

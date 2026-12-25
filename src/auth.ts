import { createLocalJWKSet, createRemoteJWKSet, jwtVerify } from "jose";
import { SYNC_AUDIENCE_PREFIX, SYNC_REQUIRED_SCOPE } from "./constants";
import { sha256Hex } from "./crypto";
import type { Env, SyncMode, SyncPrincipal } from "./types";

let cachedRemoteKeys:
  | { url: string; keys: ReturnType<typeof createRemoteJWKSet> }
  | undefined;

export function resolveSyncMode(env: Env): SyncMode {
  return env.SYNC_MODE?.trim().toLowerCase() === "official"
    ? "official"
    : "byod";
}

export function resolvePublicOrigin(env: Env, request: Request): string {
  const configured = env.SYNC_PUBLIC_ORIGIN?.trim();
  if (configured) {
    return new URL(configured).origin;
  }
  return new URL(request.url).origin;
}

function bearerToken(header: string | undefined): string | null {
  if (!header) return null;
  const match = header.match(/^Bearer\s+(.+)$/i);
  return match?.[1]?.trim() || null;
}

export type AuthOutcome =
  | { ok: true; principal: SyncPrincipal }
  | { ok: false; status: 401 | 403 | 500; code: string; message: string };

export async function authenticateSyncRequest(
  request: Request,
  env: Env,
): Promise<AuthOutcome> {
  const token = bearerToken(request.headers.get("authorization") ?? undefined);
  if (!token) {
    return {
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
      message: "Missing Bearer sync token.",
    };
  }

  const issuer = env.AUTH_JWT_ISSUER?.trim();
  const jwksUrl = env.AUTH_JWKS_URL?.trim();
  if (!issuer || (!jwksUrl && !env.TEST_LOCAL_JWKS)) {
    return {
      ok: false,
      status: 500,
      code: "AUTH_MISCONFIGURED",
      message: "AUTH_JWT_ISSUER and AUTH_JWKS_URL must be configured.",
    };
  }

  const publicOrigin = resolvePublicOrigin(env, request);
  const expectedAudience = `${SYNC_AUDIENCE_PREFIX}${publicOrigin}`;

  let keySet: ReturnType<typeof createRemoteJWKSet> | ReturnType<typeof createLocalJWKSet>;
  if (env.TEST_LOCAL_JWKS) {
    keySet = createLocalJWKSet(env.TEST_LOCAL_JWKS);
  } else {
    if (!cachedRemoteKeys || cachedRemoteKeys.url !== jwksUrl) {
      cachedRemoteKeys = {
        url: jwksUrl!,
        keys: createRemoteJWKSet(new URL(jwksUrl!), { timeoutDuration: 5000 }),
      };
    }
    keySet = cachedRemoteKeys.keys;
  }

  let sub: string;
  try {
    const { payload } = await jwtVerify(token, keySet, {
      issuer,
      audience: expectedAudience,
      algorithms: ["EdDSA"],
      requiredClaims: ["sub", "iat", "exp"],
    });
    if (typeof payload.sub !== "string" || !payload.sub.trim()) {
      return {
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
        message: "Token subject is missing.",
      };
    }
    if (payload.scope !== SYNC_REQUIRED_SCOPE) {
      return {
        ok: false,
        status: 403,
        code: "FORBIDDEN",
        message: "Token scope does not grant sync access.",
      };
    }
    sub = payload.sub.trim();
  } catch {
    return {
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
      message: "Sync token is invalid, expired, or bound to another origin.",
    };
  }

  const mode = resolveSyncMode(env);

  return {
    ok: true,
    principal: {
      userId: sub,
      userHash: await sha256Hex(sub),
      mode,
      audience: expectedAudience,
    },
  };
}

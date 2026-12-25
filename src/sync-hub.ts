import { DurableObject } from "cloudflare:workers";
import type { Env } from "./types";

const WS_PING = "ping";
const WS_PONG = "pong";

/**
 * Per-(user, workspace) Durable Object that fans out lightweight sync notifications
 * over hibernatable WebSockets. Stores no business data; D1 remains the sole truth.
 */
export class SyncHub extends DurableObject<Env> {
  async fetch(request: Request): Promise<Response> {
    if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket upgrade", { status: 426 });
    }
    const deviceId = request.headers.get("x-vein-device-id")?.trim() || "unknown";
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server, [deviceId]);
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message === "string" && message === WS_PING) {
      ws.send(WS_PONG);
    }
  }

  async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    try {
      ws.close(code, reason);
    } catch {
      // Socket already closed.
    }
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    try {
      ws.close(1011, "WebSocket error");
    } catch {
      // Socket already closed.
    }
  }

  /** Broadcasts a monotonic latest_seq poke to all connected peer devices except originDeviceId. */
  async broadcast(latestSeq: number, originDeviceId: string): Promise<void> {
    const payload = JSON.stringify({
      type: "sync",
      latest_seq: latestSeq,
    });
    for (const ws of this.ctx.getWebSockets()) {
      const tags = this.ctx.getTags(ws);
      if (originDeviceId && tags.includes(originDeviceId)) {
        continue;
      }
      try {
        ws.send(payload);
      } catch {
        try {
          ws.close(1011, "Send failed");
        } catch {
          // Ignore already closed socket.
        }
      }
    }
  }
}

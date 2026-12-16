import { describe, it } from "node:test";
import assert from "node:assert/strict";
import express from "express";
import { envSchema } from "../src/config/env.config";
import { EventBusService } from "../src/common/services/event-bus.service";
import { GATEWAY_HEADERS } from "../src/common/constants/gateway.constant";
import { fileInternalRouter } from "../src/modules/files/file.route";
import {
  createRateLimiter,
  internalRateLimitMiddleware,
} from "../src/middlewares/rate-limit.middleware";
import { extractTokenFromRequest } from "../src/middlewares/auth.middleware";

describe("M10 Media Service Backbone Hardening", () => {
  it("extractTokenFromRequest prioritizes Bearer header over cookie", () => {
    const req = {
      headers: { authorization: "Bearer header-token" },
      cookies: { accessToken: "cookie-token" },
    } as any;
    assert.equal(extractTokenFromRequest(req), "header-token");
  });

  it("mounts fileInternalRouter outside requireGatewayOrigin so M2M calls bypass gateway check", async () => {
    const app = express();
    app.use(express.json());
    app.use(
      "/api/v1/files/internal",
      internalRateLimitMiddleware,
      fileInternalRouter,
    );
    app.use(
      "/api/v1/files",
      (req, res, next) => {
        if (req.headers[GATEWAY_HEADERS.INTERNAL_SECRET] !== "gw-secret") {
          res.status(403).json({ success: false, message: "Gateway required" });
          return;
        }
        next();
      },
      (_req, res) => res.status(200).json({ ok: true }),
    );
    app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
      res.status(err?.statusCode || 500).json({ success: false, code: err?.code, message: err?.message });
    });

    const server = app.listen(0);
    try {
      const { port } = server.address() as { port: number };
      const m2mRes = await fetch(`http://127.0.0.1:${port}/api/v1/files/internal/cleanup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      assert.notEqual(m2mRes.status, 403);

      const publicRes = await fetch(`http://127.0.0.1:${port}/api/v1/files`);
      assert.equal(publicRes.status, 403);
    } finally {
      server.close();
    }
  });

  it("EventBusService redacts SENSITIVE_OUTBOX_FIELDS in moveToDlq and skips markPublished when relay offline", async () => {
    const bus = new EventBusService();
    let markedPublished = false;
    let markedFailed = false;

    await bus.moveToDlq(
      {
        id: "01950000-0000-7000-8000-000000000011",
        name: "file.uploaded_unconfirmed" as any,
        payload: { presignedUrl: "https://secret-signed", fileId: "f1" } as any,
        aggregateId: "f1",
        timestamp: Date.now(),
      },
      "boom",
      3,
    );
    const dlq = bus.getDlqEvents();
    assert.equal(dlq.length, 1);
    assert.equal((dlq[0].envelope.payload as any).presignedUrl, "[REDACTED]");
    assert.equal((dlq[0].envelope.payload as any).fileId, "f1");

    (bus as any).isRedisAvailable = false;
    (bus as any).outboxRepo = {
      claimPendingEvents: async () => [
        {
          id: "01950000-0000-7000-8000-000000000012",
          eventType: "remote.unhandled.event",
          payload: { ok: true },
          aggregateId: null,
          createdAt: new Date(),
        },
      ],
      markPublished: async () => {
        markedPublished = true;
      },
      markFailed: async () => {
        markedFailed = true;
      },
    };

    const count = await bus.relayPendingOutboxEvents(10);
    assert.equal(count, 0);
    assert.equal(markedPublished, false);
    assert.equal(markedFailed, true);
  });

  it("createRateLimiter sync path initializes and increments properly without ReferenceError", () => {
    const mw = createRateLimiter({ windowMs: 60000, maxRequests: 2 });
    let calls = 0;
    const req: any = { ip: "127.0.0.1", baseUrl: "/api/v1/files", path: "/", headers: {} };
    const res: any = { setHeader: () => {}, status: () => res, json: () => {} };
    mw(req, res, () => {
      calls++;
    });
    mw(req, res, () => {
      calls++;
    });
    assert.equal(calls, 2);
  });

  it("envSchema requires RS256, non-localhost MEDIA_DATABASE_URL, and >=32 INTERNAL_SERVICE_TOKEN in production", () => {
    const valid = {
      NODE_ENV: "production",
      JWT_ALGORITHM: "RS256",
      MEDIA_DATABASE_URL: "postgresql://u:p@ppe-postgres:5432/ppe_media_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
      GATEWAY_INTERNAL_SECRET: "g".repeat(32),
      INTERNAL_SERVICE_TOKEN: "i".repeat(32),
      PPE_MINIO_ROOT_USER: "prod_minio_user",
      PPE_MINIO_ROOT_PASSWORD: "prod_minio_secret_value",
    };

    assert.equal(envSchema.safeParse(valid).success, true);
    assert.equal(
      envSchema.safeParse({
        ...valid,
        MEDIA_DATABASE_URL: "postgresql://u:p@localhost:5433/ppe_media_db",
      }).success,
      false,
    );
    assert.equal(
      envSchema.safeParse({
        ...valid,
        INTERNAL_SERVICE_TOKEN: "short",
      }).success,
      false,
    );
    assert.equal(
      envSchema.safeParse({
        ...valid,
        JWT_ALGORITHM: "HS256",
      }).success,
      false,
    );
  });
});


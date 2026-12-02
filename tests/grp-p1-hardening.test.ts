import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import type { AddressInfo } from "node:net";
import jwt from "jsonwebtoken";
import mediaApp from "../src/media.app";
import { createVerifyJwtLocally } from "../src/middlewares/verify-jwt-locally.middleware";
import { createRequireGatewayOrigin } from "../src/middlewares/request-id.middleware";
import { envConfig, envSchema } from "../src/config/env.config";
import { jwtConfig } from "../src/config/jwt.config";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { JWT_PURPOSE } from "../src/common/constants/jwt.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { NOTIFICATION_CHANNEL } from "../src/common/constants/notification.constant";
import { DEFAULT_SAFETY_CONFIG } from "../src/common/constants/site.constant";

describe("GRP-P1-01..04: Media hardening regression suite", () => {
  it("GRP-P1-01: verifyJwtLocally rejects RS256 token with missing purpose (fail-closed)", async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });

    const middleware = createVerifyJwtLocally({ publicKey });
    const missingPurposeToken = jwt.sign(
      {
        id: "01950000-0000-7000-8000-000000000401",
        role: "USER",
        permissions: [PERMISSIONS.FILE_READ],
      },
      privateKey,
      { algorithm: "RS256", expiresIn: "5m" },
    );

    const req: any = { headers: { authorization: `Bearer ${missingPurposeToken}` }, cookies: {} };
    let err: any;
    await middleware(req, {} as any, (e?: any) => {
      err = e;
    });
    assert.ok(err);
    assert.equal(err.statusCode, 401);
  });

  it("GRP-P1-02: maintenanceGuard runs post-auth (401 unauth, 503 USER, bypasses ADMIN)", async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const jwk = crypto.createPublicKey(publicKey).export({ format: "jwk" }) as any;
    jwk.kid = "media-maint-kid-1";
    jwk.use = "sig";
    jwk.alg = "RS256";

    const origFetch = globalThis.fetch;
    const origJwks = (jwtConfig as any).authJwksUrl;
    const origSecret = envConfig.gateway.internalSecret;
    const origMaint = process.env.MAINTENANCE_MODE;
    const server = mediaApp.listen(0);
    const { port } = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      (jwtConfig as any).authJwksUrl = "http://identity.local/.well-known/jwks.json";
      globalThis.fetch = (async (input: any, init?: any) => {
        const url = typeof input === "string" ? input : input?.url;
        if (url === "http://identity.local/.well-known/jwks.json") {
          return new Response(JSON.stringify({ keys: [jwk] }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return origFetch(input, init);
      }) as any;
      (envConfig.gateway as any).internalSecret = "";
      process.env.MAINTENANCE_MODE = "true";

      const unauth = await fetch(`${baseUrl}/api/v1/files/upload-url`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      });
      assert.equal(unauth.status, 401);

      const userToken = jwt.sign(
        {
          id: "01950000-0000-7000-8000-000000000402",
          role: "USER",
          purpose: JWT_PURPOSE.ACCESS,
          permissions: [PERMISSIONS.FILE_UPLOAD],
        },
        privateKey,
        { algorithm: "RS256", keyid: "media-maint-kid-1", expiresIn: "5m" },
      );
      const userRes = await fetch(`${baseUrl}/api/v1/files/upload-url`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${userToken}`,
        },
        body: "{}",
      });
      assert.equal(userRes.status, 503);

      const adminToken = jwt.sign(
        {
          id: "01950000-0000-7000-8000-000000000403",
          role: "ADMIN",
          purpose: JWT_PURPOSE.ACCESS,
          permissions: [PERMISSIONS.FILE_MANAGE],
        },
        privateKey,
        { algorithm: "RS256", keyid: "media-maint-kid-1", expiresIn: "5m" },
      );
      const adminRes = await fetch(`${baseUrl}/api/v1/files/upload-url`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${adminToken}`,
        },
        body: "{}",
      });
      assert.ok([400, 422].includes(adminRes.status));
    } finally {
      globalThis.fetch = origFetch;
      process.env.MAINTENANCE_MODE = origMaint;
      (jwtConfig as any).authJwksUrl = origJwks;
      (envConfig.gateway as any).internalSecret = origSecret;
      await new Promise((resolve) => server.close(() => resolve(undefined)));
    }
  });

  it("GRP-P1-03 & GRP-P1-04: fail-closed GATEWAY_INTERNAL_SECRET in prod and synced constants", () => {
    const missing = envSchema.safeParse({
      NODE_ENV: "production",
      MEDIA_DATABASE_URL: "postgresql://u:p@ppe-postgres:5432/ppe_media_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
    });
    assert.equal(missing.success, false);

    const origNodeEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = "production";
    try {
      let err: any;
      createRequireGatewayOrigin("")(
        { path: "/api/v1/files", headers: {} } as any,
        {} as any,
        (e?: any) => {
          err = e;
        },
      );
      assert.ok(err);
      assert.equal(err.statusCode, 403);
      assert.equal(err.code, ERROR_CODE.GATEWAY_REQUIRED);
    } finally {
      process.env.NODE_ENV = origNodeEnv;
    }

    assert.equal(NOTIFICATION_CHANNEL.ZALO_BOT, "ZALO_BOT");
    assert.equal(DEFAULT_SAFETY_CONFIG.CONFIRMATION_DURATION, 2);
    assert.equal(DEFAULT_SAFETY_CONFIG.VEST_CONFIRMATION_DURATION, 4);
  });
});

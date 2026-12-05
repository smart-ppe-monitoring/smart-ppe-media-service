import { describe, test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import { authMiddleware } from "../src/middlewares/auth.middleware";
import { jwtConfig } from "../src/config/jwt.config";
import { jwtKeyService } from "../src/common/services/jwt-key.service";
import { defaultJwksResolver } from "../src/common/helpers/jwks.helper";
import { JWT_PURPOSE } from "../src/common/constants/jwt.constant";
import { ROLES } from "../src/common/constants/role.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { AppError } from "../src/common/errors/app-error";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { FileService } from "../src/modules/files/file.service";
import { FileController } from "../src/modules/files/file.controller";

function generateRsaKeyPairWithJwk(kid: string) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const jwk = crypto.createPublicKey(publicKey).export({ format: "jwk" }) as Record<
    string,
    unknown
  >;
  jwk.kid = kid;
  jwk.use = "sig";
  jwk.alg = "RS256";
  return { publicKey, privateKey, jwk };
}

describe("Issue #2: Dynamic JWKS resolver (AUTH_JWKS_URL) and req.user siteId/siteIds sync in authMiddleware", () => {
  test("verifies RS256 token signed by rotated key via AUTH_JWKS_URL when static key is old and caches in RAM", async () => {
    const key1 = generateRsaKeyPairWithJwk("old-static-kid-1");
    const key2 = generateRsaKeyPairWithJwk("rotated-kid-2");

    const origFetch = globalThis.fetch;
    const origJwksUrl = (jwtConfig as any).authJwksUrl;
    const origConfigPub = (jwtConfig as any).publicKey;
    const origSvcPub = (jwtKeyService as any).publicKeyPem;
    const origSvcPriv = (jwtKeyService as any).privateKeyPem;
    const origSvcKid = (jwtKeyService as any).keyId;

    let fetchCount = 0;

    try {
      defaultJwksResolver.clearCache();
      (jwtKeyService as any).publicKeyPem = key1.publicKey;
      (jwtKeyService as any).privateKeyPem = key1.privateKey;
      (jwtKeyService as any).keyId = "old-static-kid-1";
      (jwtConfig as any).publicKey = key1.publicKey;
      (jwtConfig as any).authJwksUrl =
        "http://identity-service:9999/.well-known/jwks.json";

      globalThis.fetch = (async (input: any) => {
        const url = typeof input === "string" ? input : input?.url;
        if (url === "http://identity-service:9999/.well-known/jwks.json") {
          fetchCount++;
          return new Response(JSON.stringify({ keys: [key2.jwk] }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        throw new Error(`Unexpected fetch URL: ${url}`);
      }) as any;

      const rotatedToken = jwt.sign(
        {
          sub: "01950000-0000-7000-8000-000000000201",
          email: "rotated@smartppe.local",
          role: ROLES.SAFETY_MANAGER,
          purpose: JWT_PURPOSE.ACCESS,
          permissions: [PERMISSIONS.FILE_READ],
        },
        key2.privateKey,
        { algorithm: "RS256", keyid: "rotated-kid-2", expiresIn: "5m" },
      );

      const req1: any = {
        headers: { authorization: `Bearer ${rotatedToken}` },
        query: {},
        cookies: {},
      };
      let err1: any = null;
      await authMiddleware(req1, {} as any, (err?: any) => {
        err1 = err || null;
      });

      assert.equal(err1, null);
      assert.equal(req1.user?.id, "01950000-0000-7000-8000-000000000201");
      assert.equal(fetchCount, 1);

      // Second request with the same rotated kid must be served from RAM cache (fetchCount stays 1)
      const req2: any = {
        headers: { authorization: `Bearer ${rotatedToken}` },
        query: {},
        cookies: {},
      };
      let err2: any = null;
      await authMiddleware(req2, {} as any, (err?: any) => {
        err2 = err || null;
      });

      assert.equal(err2, null);
      assert.equal(fetchCount, 1);
    } finally {
      defaultJwksResolver.clearCache();
      globalThis.fetch = origFetch;
      (jwtConfig as any).authJwksUrl = origJwksUrl;
      (jwtConfig as any).publicKey = origConfigPub;
      (jwtKeyService as any).publicKeyPem = origSvcPub;
      (jwtKeyService as any).privateKeyPem = origSvcPriv;
      (jwtKeyService as any).keyId = origSvcKid;
    }
  });

  test("refreshes JWKS on same-kid key rotation after cooldown expires", async () => {
    const key1 = generateRsaKeyPairWithJwk("shared-kid");
    const key2 = generateRsaKeyPairWithJwk("shared-kid");

    const origFetch = globalThis.fetch;
    const origDateNow = Date.now;
    const origJwksUrl = (jwtConfig as any).authJwksUrl;
    const origConfigPub = (jwtConfig as any).publicKey;
    const origSvcPub = (jwtKeyService as any).publicKeyPem;
    const origSvcPriv = (jwtKeyService as any).privateKeyPem;

    let nowMs = 1_700_000_000_000;
    let serveKey2 = false;
    let fetchCount = 0;

    try {
      Date.now = () => nowMs;
      defaultJwksResolver.clearCache();
      (jwtKeyService as any).publicKeyPem = "";
      (jwtKeyService as any).privateKeyPem = "";
      (jwtConfig as any).publicKey = "";
      (jwtConfig as any).authJwksUrl =
        "http://identity-service:9999/.well-known/jwks.json";

      globalThis.fetch = (async () => {
        fetchCount++;
        return new Response(
          JSON.stringify({ keys: [serveKey2 ? key2.jwk : key1.jwk] }),
          {
            status: 200,
            headers: { "content-type": "application/json" },
          },
        );
      }) as any;

      const token1 = jwt.sign(
        {
          id: "01950000-0000-7000-8000-000000000202",
          email: "u1@smartppe.local",
          role: ROLES.USER,
          purpose: JWT_PURPOSE.ACCESS,
        },
        key1.privateKey,
        { algorithm: "RS256", keyid: "shared-kid", expiresIn: "5m" },
      );
      const req1: any = {
        headers: { authorization: `Bearer ${token1}` },
        query: {},
        cookies: {},
      };
      let err1: any = null;
      await authMiddleware(req1, {} as any, (e?: any) => {
        err1 = e || null;
      });
      assert.equal(err1, null);
      assert.equal(fetchCount, 1);

      // Rotate key behind the same kid after 10s cooldown window
      serveKey2 = true;
      nowMs += 11_000;

      const token2 = jwt.sign(
        {
          id: "01950000-0000-7000-8000-000000000203",
          email: "u2@smartppe.local",
          role: ROLES.USER,
          purpose: JWT_PURPOSE.ACCESS,
        },
        key2.privateKey,
        { algorithm: "RS256", keyid: "shared-kid", expiresIn: "5m" },
      );
      const req2: any = {
        headers: { authorization: `Bearer ${token2}` },
        query: {},
        cookies: {},
      };
      let err2: any = null;
      await authMiddleware(req2, {} as any, (e?: any) => {
        err2 = e || null;
      });
      assert.equal(err2, null);
      assert.equal(req2.user?.id, "01950000-0000-7000-8000-000000000203");
      assert.equal(fetchCount, 2);
    } finally {
      Date.now = origDateNow;
      defaultJwksResolver.clearCache();
      globalThis.fetch = origFetch;
      (jwtConfig as any).authJwksUrl = origJwksUrl;
      (jwtConfig as any).publicKey = origConfigPub;
      (jwtKeyService as any).publicKeyPem = origSvcPub;
      (jwtKeyService as any).privateKeyPem = origSvcPriv;
    }
  });

  test("enforces 10s JWKS cooldown against unknown-kid flooding (single outbound fetch) and returns 500 when both static key and AUTH_JWKS_URL are absent", async () => {
    const rogue = generateRsaKeyPairWithJwk("rogue-unknown-1");
    const valid = generateRsaKeyPairWithJwk("valid-kid-1");

    const origFetch = globalThis.fetch;
    const origJwksUrl = (jwtConfig as any).authJwksUrl;
    const origConfigPub = (jwtConfig as any).publicKey;
    const origSvcPub = (jwtKeyService as any).publicKeyPem;
    const origSvcPriv = (jwtKeyService as any).privateKeyPem;

    let fetchCount = 0;

    try {
      defaultJwksResolver.clearCache();
      (jwtKeyService as any).publicKeyPem = "";
      (jwtKeyService as any).privateKeyPem = "";
      (jwtConfig as any).publicKey = "";
      (jwtConfig as any).authJwksUrl =
        "http://identity-service:9999/.well-known/jwks.json";

      globalThis.fetch = (async () => {
        fetchCount++;
        return new Response(JSON.stringify({ keys: [valid.jwk] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }) as any;

      for (let i = 1; i <= 4; i++) {
        const bogusToken = jwt.sign(
          {
            id: `01950000-0000-7000-8000-00000000021${i}`,
            email: `atk${i}@smartppe.local`,
            role: ROLES.USER,
            purpose: JWT_PURPOSE.ACCESS,
          },
          rogue.privateKey,
          { algorithm: "RS256", keyid: `unknown-kid-${i}`, expiresIn: "5m" },
        );
        const req: any = {
          headers: { authorization: `Bearer ${bogusToken}` },
          query: {},
          cookies: {},
        };
        let err: any = null;
        await authMiddleware(req, {} as any, (e?: any) => {
          err = e || null;
        });
        assert.ok(err instanceof AppError);
        assert.equal(err.statusCode, 401);
      }

      assert.equal(
        fetchCount,
        1,
        "Unknown-kid burst within 10s cooldown must trigger at most 1 JWKS fetch",
      );

      // When both static key and AUTH_JWKS_URL are absent, authMiddleware fails with 500
      (jwtConfig as any).authJwksUrl = "";
      const validToken = jwt.sign(
        {
          id: "01950000-0000-7000-8000-000000000219",
          email: "u@smartppe.local",
          role: ROLES.USER,
          purpose: JWT_PURPOSE.ACCESS,
        },
        valid.privateKey,
        { algorithm: "RS256", keyid: "valid-kid-1", expiresIn: "5m" },
      );
      const noKeyReq: any = {
        headers: { authorization: `Bearer ${validToken}` },
        query: {},
        cookies: {},
      };
      let noKeyErr: any = null;
      await authMiddleware(noKeyReq, {} as any, (e?: any) => {
        noKeyErr = e || null;
      });
      assert.ok(noKeyErr instanceof AppError);
      assert.equal(noKeyErr.statusCode, 500);
      assert.equal(noKeyErr.code, ERROR_CODE.INTERNAL_SERVER_ERROR);
    } finally {
      defaultJwksResolver.clearCache();
      globalThis.fetch = origFetch;
      (jwtConfig as any).authJwksUrl = origJwksUrl;
      (jwtConfig as any).publicKey = origConfigPub;
      (jwtKeyService as any).publicKeyPem = origSvcPub;
      (jwtKeyService as any).privateKeyPem = origSvcPriv;
    }
  });

  test("populates req.user.siteId and req.user.siteIds from JWT claims and enforces site scoping via FileController", async () => {
    const keyPair = generateRsaKeyPairWithJwk("site-scope-kid-1");
    const siteA = "11111111-1111-7000-8000-111111111111";
    const siteB = "22222222-2222-7000-8000-222222222222";
    const siteC = "33333333-3333-7000-8000-333333333333";

    const origFetch = globalThis.fetch;
    const origJwksUrl = (jwtConfig as any).authJwksUrl;
    const origConfigPub = (jwtConfig as any).publicKey;
    const origSvcPub = (jwtKeyService as any).publicKeyPem;
    const origSvcPriv = (jwtKeyService as any).privateKeyPem;

    try {
      defaultJwksResolver.clearCache();
      (jwtKeyService as any).publicKeyPem = "";
      (jwtKeyService as any).privateKeyPem = "";
      (jwtConfig as any).publicKey = "";
      (jwtConfig as any).authJwksUrl =
        "http://identity-service:9999/.well-known/jwks.json";

      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ keys: [keyPair.jwk] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        })) as any;

      // 1. Multi-site payload using RFC 7519 `sub`
      const multiSiteToken = jwt.sign(
        {
          sub: "aaaaaaaa-aaaa-7000-8000-aaaaaaaaaaaa",
          email: "mgr@smartppe.local",
          role: ROLES.SAFETY_MANAGER,
          siteId: siteA,
          siteIds: [siteA, siteB],
          permissions: [PERMISSIONS.FILE_READ, PERMISSIONS.FILE_MANAGE],
          purpose: JWT_PURPOSE.ACCESS,
        },
        keyPair.privateKey,
        { algorithm: "RS256", keyid: "site-scope-kid-1", expiresIn: "5m" },
      );

      const multiReq: any = {
        headers: { authorization: `Bearer ${multiSiteToken}` },
        query: {},
        cookies: {},
        params: {},
      };
      let multiErr: any = null;
      await authMiddleware(multiReq, {} as any, (e?: any) => {
        multiErr = e || null;
      });
      assert.equal(multiErr, null);
      assert.equal(multiReq.user.id, "aaaaaaaa-aaaa-7000-8000-aaaaaaaaaaaa");
      assert.equal(multiReq.user.siteId, siteA);
      assert.deepEqual(multiReq.user.siteIds, [siteA, siteB]);

      // 2. Single-site payload without siteIds array -> derives siteIds = [siteA]
      const singleSiteToken = jwt.sign(
        {
          sub: "bbbbbbbb-bbbb-7000-8000-bbbbbbbbbbbb",
          email: "single@smartppe.local",
          role: ROLES.SAFETY_MANAGER,
          siteId: siteA,
          permissions: [PERMISSIONS.FILE_READ],
          purpose: JWT_PURPOSE.ACCESS,
        },
        keyPair.privateKey,
        { algorithm: "RS256", keyid: "site-scope-kid-1", expiresIn: "5m" },
      );
      const singleReq: any = {
        headers: { authorization: `Bearer ${singleSiteToken}` },
        query: {},
        cookies: {},
      };
      let singleErr: any = null;
      await authMiddleware(singleReq, {} as any, (e?: any) => {
        singleErr = e || null;
      });
      assert.equal(singleErr, null);
      assert.equal(singleReq.user.siteId, siteA);
      assert.deepEqual(singleReq.user.siteIds, [siteA]);

      // 3. Unscoped payload -> siteId: null, siteIds: []
      const unscopedToken = jwt.sign(
        {
          id: "cccccccc-cccc-7000-8000-cccccccccccc",
          email: "unscoped@smartppe.local",
          role: ROLES.USER,
          permissions: [],
          purpose: JWT_PURPOSE.ACCESS,
        },
        keyPair.privateKey,
        { algorithm: "RS256", keyid: "site-scope-kid-1", expiresIn: "5m" },
      );
      const unscopedReq: any = {
        headers: { authorization: `Bearer ${unscopedToken}` },
        query: {},
        cookies: {},
      };
      let unscopedErr: any = null;
      await authMiddleware(unscopedReq, {} as any, (e?: any) => {
        unscopedErr = e || null;
      });
      assert.equal(unscopedErr, null);
      assert.equal(unscopedReq.user.siteId, null);
      assert.deepEqual(unscopedReq.user.siteIds, []);

      // 4. End-to-end check with FileController.findById: siteA allowed, siteC denied 403
      const filesById: Record<string, any> = {
        "01950000-0000-7000-8000-000000000a01": {
          id: "01950000-0000-7000-8000-000000000a01",
          userId: "dddddddd-dddd-7000-8000-dddddddddddd",
          siteId: siteA,
          bucketKey: `evidence/${siteA}/a.jpg`,
          originalName: "a.jpg",
          fileName: "a.jpg",
          mimeType: "image/jpeg",
          size: 1024,
          folder: "evidence",
          isPublic: false,
          isConfirmed: true,
        },
        "01950000-0000-7000-8000-000000000c01": {
          id: "01950000-0000-7000-8000-000000000c01",
          userId: "eeeeeeee-eeee-7000-8000-eeeeeeeeeeee",
          siteId: siteC,
          bucketKey: `evidence/${siteC}/c.jpg`,
          originalName: "c.jpg",
          fileName: "c.jpg",
          mimeType: "image/jpeg",
          size: 1024,
          folder: "evidence",
          isPublic: false,
          isConfirmed: true,
        },
      };

      const mockRepo: any = {
        findById: async (id: string) => filesById[id] || null,
        createAuditLog: async () => ({}),
      };
      const mockR2: any = {
        getPublicUrl: (key: string) => `https://cdn.local/${key}`,
        getPresignedDownloadUrl: async (key: string) => `https://cdn.local/${key}?sig=1`,
      };
      const controller = new FileController(new FileService(mockRepo, mockR2));

      // Allowed siteA file
      let ctrlPayload: any = null;
      const resA: any = {
        json: (body: any) => {
          ctrlPayload = body;
          return resA;
        },
      };
      await controller.findById(
        {
          ...multiReq,
          params: { id: "01950000-0000-7000-8000-000000000a01" },
        } as any,
        resA,
        (err?: any) => {
          assert.ifError(err);
        },
      );
      assert.equal(ctrlPayload?.success, true);
      assert.equal(ctrlPayload?.data?.siteId, siteA);

      // Forbidden siteC file
      let deniedErr: any = null;
      await controller.findById(
        {
          ...multiReq,
          params: { id: "01950000-0000-7000-8000-000000000c01" },
        } as any,
        { json: () => ({}) } as any,
        (err?: any) => {
          deniedErr = err;
        },
      );
      assert.ok(deniedErr instanceof AppError);
      assert.equal(deniedErr.statusCode, 403);
      assert.equal(deniedErr.code, ERROR_CODE.FORBIDDEN);
    } finally {
      defaultJwksResolver.clearCache();
      globalThis.fetch = origFetch;
      (jwtConfig as any).authJwksUrl = origJwksUrl;
      (jwtConfig as any).publicKey = origConfigPub;
      (jwtKeyService as any).publicKeyPem = origSvcPub;
      (jwtKeyService as any).privateKeyPem = origSvcPriv;
    }
  });
});

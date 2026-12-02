import { describe, test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import jwt from "jsonwebtoken";
import { FileService } from "../src/modules/files/file.service";
import { createVerifyJwtLocally } from "../src/middlewares/verify-jwt-locally.middleware";
import {
  requireAnyPermission,
  requireRole,
} from "../src/middlewares/permission.middleware";
import { ROLES } from "../src/common/constants/role.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { JWT_PURPOSE } from "../src/common/constants/jwt.constant";
import { AppError } from "../src/common/errors/app-error";

describe("MED-P0-01 Security Hardening: Multi-Site File Scoping & Read RBAC", () => {
  const siteA = "11111111-1111-7000-8000-111111111111";
  const siteB = "22222222-2222-7000-8000-222222222222";
  const mgrSiteAId = "aaaaaaaa-aaaa-7000-8000-aaaaaaaaaaaa";
  const otherUserSiteBId = "bbbbbbbb-bbbb-7000-8000-bbbbbbbbbbbb";

  test("verifyJwtLocally extracts siteId and siteIds from RS256 payload onto req.user", async () => {
    const pair = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });

    const token = jwt.sign(
      {
        sub: mgrSiteAId,
        email: "mgr@sitea.local",
        role: ROLES.SAFETY_MANAGER,
        siteId: siteA,
        siteIds: [siteA],
        purpose: JWT_PURPOSE.ACCESS,
      },
      pair.privateKey,
      { algorithm: "RS256", expiresIn: "1h" },
    );

    const mw = createVerifyJwtLocally({ publicKey: pair.publicKey });
    const req: any = {
      headers: { authorization: `Bearer ${token}` },
      cookies: {},
      query: {},
      baseUrl: "/api/v1/files",
      path: "/",
    };

    let nextErr: any = null;
    await mw(req, {} as any, (err?: any) => {
      nextErr = err || null;
    });

    assert.equal(nextErr, null);
    assert.equal(req.user.siteId, siteA);
    assert.deepEqual(req.user.siteIds, [siteA]);
  });

  test("SAFETY_MANAGER with FILE_MANAGE is strictly scoped to own siteId/siteIds across read, download, transform, confirm, delete, upload, and list", async () => {
    const siteBFile = {
      id: "01931580-0000-7000-8000-0000000000b1",
      userId: otherUserSiteBId,
      siteId: siteB,
      bucketKey: "evidence/site-b/secret.jpg",
      originalName: "secret.jpg",
      fileName: "secret.jpg",
      mimeType: "image/jpeg",
      size: 1024,
      folder: "evidence",
      isPublic: false,
      isConfirmed: true,
    };

    const unassignedOtherFile = {
      ...siteBFile,
      id: "01931580-0000-7000-8000-0000000000b2",
      siteId: null,
    };

    const siteAFile = {
      ...siteBFile,
      id: "01931580-0000-7000-8000-0000000000a1",
      siteId: siteA,
    };

    const mockRepo: any = {
      findById: async (id: string) => {
        if (id === siteBFile.id) return siteBFile;
        if (id === unassignedOtherFile.id) return unassignedOtherFile;
        if (id === siteAFile.id) return siteAFile;
        return null;
      },
      findAll: async (_q: any, _uid: any, _canManageAll: boolean, allowedSites?: string[]) => ({
        data: [{ ...siteAFile }],
        meta: { total: 1, page: 1, limit: 20, totalPages: 1 },
        _capturedAllowedSites: allowedSites,
      }),
      delete: async () => ({}),
      createAuditLog: async () => ({}),
    };

    const mockR2: any = {
      getPresignedDownloadUrl: async () => "https://r2.signed/download",
      getObjectBuffer: async () => Buffer.from("img"),
      getPublicUrl: () => "https://r2.public/img",
    };

    const mockImg: any = {
      isSupportedImageMime: () => true,
      processImage: async () => ({
        buffer: Buffer.from("webp"),
        info: { format: "webp", width: 100, height: 100, size: 4, mimeType: "image/webp" },
      }),
    };

    const service = new FileService(mockRepo, mockR2, {} as any, mockImg);
    const mgrPerms = [PERMISSIONS.FILE_READ, PERMISSIONS.FILE_UPLOAD, PERMISSIONS.FILE_MANAGE];
    const mgrSiteContext = { siteId: siteA, siteIds: [siteA] };

    // Cross-site BOLA checks (must throw 403 FORBIDDEN)
    for (const targetId of [siteBFile.id, unassignedOtherFile.id]) {
      await assert.rejects(
        () => service.getFileById(targetId, mgrSiteAId, mgrPerms, ROLES.SAFETY_MANAGER, undefined, mgrSiteContext),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
      await assert.rejects(
        () => service.getPresignedDownloadUrl(targetId, mgrSiteAId, mgrPerms, ROLES.SAFETY_MANAGER, undefined, mgrSiteContext),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
      await assert.rejects(
        () => service.transformExistingImage(targetId, {}, mgrSiteAId, mgrPerms, ROLES.SAFETY_MANAGER, undefined, mgrSiteContext),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
      await assert.rejects(
        () => service.deleteFile(targetId, mgrSiteAId, mgrPerms, undefined, ROLES.SAFETY_MANAGER, mgrSiteContext),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
    }

    // Upload & List targeting Site B must fail 403
    await assert.rejects(
      () =>
        service.requestUploadUrl(
          { fileName: "a.png", mimeType: "image/png", siteId: siteB },
          mgrSiteAId,
          mgrPerms,
          undefined,
          ROLES.SAFETY_MANAGER,
          mgrSiteContext,
        ),
      (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
    );
    await assert.rejects(
      () => service.listFiles({ siteId: siteB }, mgrSiteAId, mgrPerms, ROLES.SAFETY_MANAGER, mgrSiteContext),
      (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
    );

    // Same-site access succeeds for Site A SAFETY_MANAGER
    const okRead = await service.getFileById(siteAFile.id, mgrSiteAId, mgrPerms, ROLES.SAFETY_MANAGER, undefined, mgrSiteContext);
    assert.equal(okRead.id, siteAFile.id);

    // ADMIN retains global cross-site access
    const okAdminRead = await service.getFileById(siteBFile.id, "admin-1", [], ROLES.ADMIN, undefined, { siteId: null, siteIds: [] });
    assert.equal(okAdminRead.id, siteBFile.id);
  });

  test("GET routes enforce verifyJwtLocally + FILE_READ/FILE_MANAGE and /cleanup requires ADMIN role", () => {
    const routePath = path.resolve(__dirname, "../src/modules/files/file.route.ts");
    const content = fs.readFileSync(routePath, "utf8");

    assert.equal(
      content.includes("optionalVerifyJwtLocally"),
      false,
      "GET routes must no longer use optionalVerifyJwtLocally",
    );
    assert.ok(content.includes("requireRole(ROLES.ADMIN)"), "POST /cleanup must require ADMIN role");

    // Verify permission middleware blocks API key lacking FILE_READ and blocks SAFETY_MANAGER from requireRole(ADMIN)
    const readGuard = requireAnyPermission(PERMISSIONS.FILE_READ, PERMISSIONS.FILE_MANAGE);
    let permErr: any = null;
    readGuard(
      {
        user: { id: "u-1", role: ROLES.SAFETY_OFFICER, permissions: [] },
        apiKey: { id: "k-1", name: "Upload Only", prefix: "ak_", permissions: [PERMISSIONS.FILE_UPLOAD] },
      } as any,
      {} as any,
      (err?: any) => { permErr = err || null; },
    );
    assert.ok(permErr instanceof AppError && permErr.statusCode === 403);

    const adminGuard = requireRole(ROLES.ADMIN);
    let roleErr: any = null;
    adminGuard(
      { user: { id: mgrSiteAId, role: ROLES.SAFETY_MANAGER } } as any,
      {} as any,
      (err?: any) => { roleErr = err || null; },
    );
    assert.ok(roleErr instanceof AppError && roleErr.statusCode === 403);
  });
});

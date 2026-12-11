import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { FileService } from "../src/modules/files/file.service";
import { StorageCleanupSubscriber } from "../src/common/subscribers/storage-cleanup.subscriber";
import { resolveSatellitePermissions } from "../src/middlewares/permission.middleware";
import { createRequireInternalServiceToken } from "../src/middlewares/internal-auth.middleware";
import { MEDIA_FOLDER, MEDIA_LIMITS } from "../src/common/constants/media.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { ROLES } from "../src/common/constants/role.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { AppError } from "../src/common/errors/app-error";

const SITE_A = "01950000-0000-7000-8000-000000000a01";
const SITE_B = "01950000-0000-7000-8000-000000000b02";
const USER_A = "01950000-0000-7000-8000-000000000u01";
const USER_B = "01950000-0000-7000-8000-000000000u02";
const FILE_SITE_B = "01950000-0000-7000-8000-000000000f02";
const FILE_SITE_A = "01950000-0000-7000-8000-000000000f01";

describe("M3 Media Service Security & Private camera-videos", () => {
  it("blocks cross-site BOLA download on legacy isPublic=true and private camera-videos, while allowing same-site PPE_CAMERA_READ (900s)", async () => {
    const records = new Map<string, any>([
      [
        FILE_SITE_B,
        {
          id: FILE_SITE_B,
          userId: USER_B,
          siteId: SITE_B,
          originalName: "site-b.mp4",
          fileName: "site-b.mp4",
          mimeType: "video/mp4",
          size: 4096,
          bucketKey: `${MEDIA_FOLDER.CAMERA_VIDEOS}/${SITE_B}/site-b.mp4`,
          folder: MEDIA_FOLDER.CAMERA_VIDEOS,
          isPublic: true,
          isConfirmed: true,
        },
      ],
      [
        FILE_SITE_A,
        {
          id: FILE_SITE_A,
          userId: USER_B,
          siteId: SITE_A,
          originalName: "site-a.mp4",
          fileName: "site-a.mp4",
          mimeType: "video/mp4",
          size: 4096,
          bucketKey: `${MEDIA_FOLDER.CAMERA_VIDEOS}/${SITE_A}/site-a.mp4`,
          folder: MEDIA_FOLDER.CAMERA_VIDEOS,
          isPublic: false,
          isConfirmed: true,
        },
      ],
    ]);

    const repo: any = {
      findById: async (id: string) => records.get(id) ?? null,
      createAuditLog: async () => ({}),
    };
    const r2: any = {
      getPresignedDownloadUrl: async (key: string, exp: number) =>
        `https://cdn.example.com/ppe-evidences/${key}?expires=${exp}&sig=ok`,
    };
    const service = new FileService(repo, r2, { publish: async () => ({}) } as any, {} as any);

    // 1. Generic USER with FILE_READ cannot download Site B camera video even when isPublic=true
    await assert.rejects(
      () =>
        service.getPresignedDownloadUrl(
          FILE_SITE_B,
          USER_A,
          [PERMISSIONS.FILE_READ],
          ROLES.USER,
          undefined,
          { siteId: null, siteIds: [] },
        ),
      (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
    );

    // 2. Site A SAFETY_OFFICER cannot download Site B camera video
    await assert.rejects(
      () =>
        service.getPresignedDownloadUrl(
          FILE_SITE_B,
          USER_A,
          [PERMISSIONS.PPE_CAMERA_READ, PERMISSIONS.FILE_READ],
          ROLES.SAFETY_OFFICER,
          undefined,
          { siteId: SITE_A, siteIds: [SITE_A] },
        ),
      (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
    );

    // 3. Site A SAFETY_OFFICER CAN download Site A private camera video uploaded by another user, TTL = 900s
    const dl = await service.getPresignedDownloadUrl(
      FILE_SITE_A,
      USER_A,
      [PERMISSIONS.PPE_CAMERA_READ],
      ROLES.SAFETY_OFFICER,
      undefined,
      { siteId: SITE_A, siteIds: [SITE_A] },
    );
    assert.equal(dl.expiresIn, MEDIA_LIMITS.CAMERA_VIDEO_PRESIGN_EXPIRES_IN);
    assert.ok(dl.downloadUrl.includes(`expires=${MEDIA_LIMITS.CAMERA_VIDEO_PRESIGN_EXPIRES_IN}`));
  });

  it("does NOT fall back to role permissions when JWT explicitly carries permissions: []", () => {
    const req: any = {
      user: {
        id: USER_A,
        role: ROLES.SAFETY_MANAGER,
        permissions: [],
      },
    };
    const resolved = resolveSatellitePermissions(req);
    assert.equal(resolved.size, 0);
    assert.deepEqual(req.user.permissions, []);
  });

  it("deletes MinIO blob & DB row immediately when confirmUpload fails size or magic bytes", async () => {
    const deletedKeys: string[] = [];
    const deletedIds: string[] = [];
    const bucketKey = `${MEDIA_FOLDER.CAMERA_VIDEOS}/${SITE_A}/bad.mp4`;
    const repo: any = {
      findById: async (id: string) =>
        id === FILE_SITE_A
          ? {
              id: FILE_SITE_A,
              userId: USER_A,
              siteId: SITE_A,
              originalName: "bad.mp4",
              fileName: "bad.mp4",
              mimeType: "video/mp4",
              size: 1024,
              bucketKey,
              folder: MEDIA_FOLDER.CAMERA_VIDEOS,
              isPublic: false,
              isConfirmed: false,
            }
          : null,
      delete: async (id: string) => {
        deletedIds.push(id);
      },
    };
    const r2: any = {
      headObject: async () => ({
        exists: true,
        size: 128,
        contentType: "video/mp4",
      }),
      getObjectHeadBytes: async () => Buffer.from("<script>alert(1)</script>"),
      deleteFile: async (key: string) => {
        deletedKeys.push(key);
      },
    };
    const service = new FileService(repo, r2, { publish: async () => ({}) } as any, {} as any);

    await assert.rejects(
      () =>
        service.confirmUpload(
          FILE_SITE_A,
          {},
          USER_A,
          [PERMISSIONS.PPE_CAMERA_MANAGE],
          undefined,
          ROLES.SAFETY_MANAGER,
          { siteId: SITE_A, siteIds: [SITE_A] },
        ),
      (err: any) => err instanceof AppError && err.statusCode === 400,
    );

    assert.deepEqual(deletedKeys, [bucketKey]);
    assert.deepEqual(deletedIds, [FILE_SITE_A]);
  });

  it("requires explicit siteId when multi-site manager requests camera-videos upload URL", async () => {
    const repo: any = { create: async () => ({}) };
    const r2: any = { getPresignedUploadUrl: async () => "https://s3/put" };
    const service = new FileService(repo, r2, { publish: async () => ({}) } as any, {} as any);

    await assert.rejects(
      () =>
        service.requestUploadUrl(
          {
            fileName: "multi.mp4",
            mimeType: "video/mp4",
            size: 1024,
            folder: MEDIA_FOLDER.CAMERA_VIDEOS,
          },
          USER_A,
          [PERMISSIONS.PPE_CAMERA_MANAGE],
          undefined,
          ROLES.SAFETY_MANAGER,
          { siteId: null, siteIds: [SITE_A, SITE_B] },
        ),
      (err: any) => err instanceof AppError && err.statusCode === 400 && err.code === ERROR_CODE.VALIDATION_ERROR,
    );
  });

  it("enforces M2M internal presign endpoint auth, site match, and periodic orphan cleanup", async () => {
    const mw = createRequireInternalServiceToken(() => "internal-secret-token-value-123456");
    let capturedErr: any = null;
    mw({ headers: {} } as any, {} as any, (err?: any) => {
      capturedErr = err;
    });
    assert.equal(capturedErr?.statusCode, 401);

    capturedErr = null;
    mw({ headers: { "x-internal-service-token": "wrong" } } as any, {} as any, (err?: any) => {
      capturedErr = err;
    });
    assert.equal(capturedErr?.statusCode, 403);

    capturedErr = null;
    mw(
      { headers: { "x-internal-service-token": "internal-secret-token-value-123456" } } as any,
      {} as any,
      (err?: any) => {
        capturedErr = err;
      },
    );
    assert.equal(capturedErr, undefined);

    const repo: any = {
      findById: async (id: string) =>
        id === FILE_SITE_A
          ? {
              id: FILE_SITE_A,
              siteId: SITE_A,
              originalName: "demo.mp4",
              bucketKey: `${MEDIA_FOLDER.CAMERA_VIDEOS}/${SITE_A}/demo.mp4`,
              folder: MEDIA_FOLDER.CAMERA_VIDEOS,
              isConfirmed: true,
            }
          : null,
      findUnconfirmedOlderThan: async () => [
        { id: "old-1", bucketKey: "general/old-1.png", createdAt: new Date(0) },
      ],
      markCleanupPending: async () => ({ count: 1 }),
      hardDeleteUnconfirmed: async () => ({ count: 1 }),
    };
    const purgedKeys: string[] = [];
    const r2: any = {
      getInternalPresignedDownloadUrl: async (key: string, exp: number) =>
        `http://ppe-minio:9000/ppe-evidences/${key}?exp=${exp}`,
      getPresignedDownloadUrl: async (key: string, exp: number) =>
        `http://localhost:9000/ppe-evidences/${key}?exp=${exp}`,
      deleteFiles: async (keys: string[]) => {
        purgedKeys.push(...keys);
      },
    };

    const service = new FileService(repo, r2, { publish: async () => ({}) } as any, {} as any);
    await assert.rejects(
      () => service.getInternalCameraVideoPresign(FILE_SITE_A, SITE_B),
      (err: any) => err instanceof AppError && err.statusCode === 403,
    );
    const res = await service.getInternalCameraVideoPresign(FILE_SITE_A, SITE_A);
    assert.ok(res.internalUrl.startsWith("http://ppe-minio:9000/"));
    assert.ok(res.presignedUrl.startsWith("http://localhost:9000/"));
    assert.equal(res.expiresIn, 900);

    const subscriber = new StorageCleanupSubscriber(undefined, r2, repo);
    const cleaned = await subscriber.cleanupStaleUnconfirmedInDb(60_000);
    assert.equal(cleaned, 1);
    assert.deepEqual(purgedKeys, ["general/old-1.png"]);
  });
});

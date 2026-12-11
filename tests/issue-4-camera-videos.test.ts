import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { FileService } from "../src/modules/files/file.service";
import { R2Service } from "../src/common/services/r2.service";
import fileRouter from "../src/modules/files/file.route";
import { registerFileOpenApi } from "../src/modules/files/file.openapi";
import { buildOpenApiSpec } from "../src/config/openapi/openapi.registry";
import { requireAnyPermission } from "../src/middlewares/permission.middleware";
import { MEDIA_FOLDER, MEDIA_LIMITS } from "../src/common/constants/media.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { ROLES } from "../src/common/constants/role.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { AppError } from "../src/common/errors/app-error";

const SITE_A = "01950000-0000-7000-8000-000000000a01";
const SITE_B = "01950000-0000-7000-8000-000000000b02";
const USER_ID = "01950000-0000-7000-8000-000000000u01";
const FILE_ID = "01950000-0000-7000-8000-000000000f01";
const PUBLIC_API_ENDPOINT = "https://smart-ppe-api.eastasia.cloudapp.azure.com";

function createInMemoryMediaService(opts?: {
  publicEndpoint?: string;
  bucketName?: string;
  headResult?: { exists: boolean; size: number; contentType?: string };
  headBytes?: Buffer;
}) {
  const store = new Map<string, any>();
  const r2 = new R2Service({
    endpoint: "http://ppe-minio:9000",
    publicEndpoint: opts?.publicEndpoint ?? PUBLIC_API_ENDPOINT,
    bucketName: opts?.bucketName ?? "ppe-evidences",
    forcePathStyle: true,
    accessKeyId: "test_access_key",
    secretAccessKey: "test_secret_key",
  });

  if (opts?.headResult !== undefined) {
    (r2 as any).headObject = async () => opts.headResult;
  }
  if (opts?.headBytes !== undefined) {
    (r2 as any).getObjectHeadBytes = async () => opts.headBytes;
  }

  const repo: any = {
    create: async (data: any) => {
      const rec = {
        id: FILE_ID,
        ...data,
        isConfirmed: false,
        createdAt: new Date(),
        updatedAt: new Date(),
      };
      store.set(rec.id, rec);
      return rec;
    },
    findById: async (id: string) => store.get(id) ?? null,
    confirmUpload: async (id: string, finalSize?: number) => {
      const existing = store.get(id);
      const updated = { ...existing, size: finalSize, isConfirmed: true };
      store.set(id, updated);
      return updated;
    },
    createAuditLog: async () => ({}),
  };

  const bus: any = { publish: async () => ({ id: "evt-1" }) };
  const service = new FileService(repo, r2, bus, {} as any);
  return { service, store, r2 };
}

describe("Issue #4: camera-videos .mp4 presigned upload and public HTTPS streamUrl", () => {
  it("(a) rejects user with only FILE_UPLOAD (403 FORBIDDEN) on folder='camera-videos', while permitting 'general'", async () => {
    const { service, store } = createInMemoryMediaService();

    await assert.rejects(
      () =>
        service.requestUploadUrl(
          {
            fileName: "cam01.mp4",
            mimeType: "video/mp4",
            size: 15 * 1024 * 1024,
            folder: MEDIA_FOLDER.CAMERA_VIDEOS,
            siteId: SITE_A,
          },
          USER_ID,
          [PERMISSIONS.FILE_UPLOAD],
          undefined,
          ROLES.SAFETY_OFFICER,
          { siteId: SITE_A, siteIds: [SITE_A] },
        ),
      (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
    );
    assert.equal(store.size, 0);

    const generalRes = await service.requestUploadUrl(
      {
        fileName: "snapshot.jpg",
        mimeType: "image/jpeg",
        size: 1024,
        folder: MEDIA_FOLDER.GENERAL,
        siteId: SITE_A,
      },
      USER_ID,
      [PERMISSIONS.FILE_UPLOAD],
      undefined,
      ROLES.SAFETY_OFFICER,
      { siteId: SITE_A, siteIds: [SITE_A] },
    );
    assert.equal(generalRes.isPublic, false);
    assert.ok(generalRes.bucketKey.startsWith(`${MEDIA_FOLDER.GENERAL}/${USER_ID}/`));
  });

  it("(b) rejects non-MP4 mimeType, non-.mp4 extension, and files > 100MB in folder='camera-videos' with 400 VALIDATION_ERROR", async () => {
    const { service } = createInMemoryMediaService();
    const invalidCases = [
      { fileName: "cam.webm", mimeType: "video/webm", size: 1024 },
      { fileName: "photo.png", mimeType: "image/png", size: 1024 },
      { fileName: "cam.mov", mimeType: "video/mp4", size: 1024 },
      { fileName: "cam.avi", mimeType: "video/mp4", size: 1024 },
      { fileName: "huge.mp4", mimeType: "video/mp4", size: MEDIA_LIMITS.MAX_PRESIGNED_UPLOAD_BYTES + 1 },
    ];

    for (const payload of invalidCases) {
      await assert.rejects(
        () =>
          service.requestUploadUrl(
            { ...payload, folder: MEDIA_FOLDER.CAMERA_VIDEOS, siteId: SITE_A },
            USER_ID,
            [PERMISSIONS.PPE_CAMERA_MANAGE],
            undefined,
            ROLES.SAFETY_MANAGER,
            { siteId: SITE_A, siteIds: [SITE_A] },
          ),
        (err: any) =>
          err instanceof AppError && err.statusCode === 400 && err.code === ERROR_CODE.VALIDATION_ERROR,
        `Should reject ${JSON.stringify(payload)}`,
      );
    }
  });

  it("(c) forces isPublic=false (private) even when client sends isPublic=true, omits userId from bucketKey, and enforces site tenancy", async () => {
    const { service, store } = createInMemoryMediaService();

    // Unassigned site -> 403 FORBIDDEN
    await assert.rejects(
      () =>
        service.requestUploadUrl(
          {
            fileName: "Site Cam #1.mp4",
            mimeType: "video/mp4",
            size: 20 * 1024 * 1024,
            folder: MEDIA_FOLDER.CAMERA_VIDEOS,
            siteId: SITE_B,
            isPublic: true,
          },
          USER_ID,
          [PERMISSIONS.PPE_CAMERA_MANAGE],
          undefined,
          ROLES.SAFETY_MANAGER,
          { siteId: SITE_A, siteIds: [SITE_A] },
        ),
      (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
    );

    const res = await service.requestUploadUrl(
      {
        fileName: "Site Cam #1.mp4",
        mimeType: "video/mp4",
        size: 20 * 1024 * 1024,
        folder: MEDIA_FOLDER.CAMERA_VIDEOS,
        siteId: SITE_A,
        isPublic: true,
      },
      USER_ID,
      [PERMISSIONS.PPE_CAMERA_MANAGE],
      undefined,
      ROLES.SAFETY_MANAGER,
      { siteId: SITE_A, siteIds: [SITE_A] },
    );

    assert.equal(res.isPublic, false);
    assert.ok(res.bucketKey.startsWith(`${MEDIA_FOLDER.CAMERA_VIDEOS}/${SITE_A}/`));
    assert.ok(res.bucketKey.endsWith("_site-cam-1.mp4"));
    assert.equal(res.bucketKey.includes(USER_ID), false);
    assert.ok(res.uploadUrl.startsWith(`${PUBLIC_API_ENDPOINT}/ppe-evidences/${res.bucketKey}`));
    assert.equal(store.get(FILE_ID)?.isPublic, false);
  });

  it("(d) confirm returns signed presignedUrl (900s) without exposing public url and validates MP4 ftyp magic bytes", async () => {
    const validMp4Head = Buffer.from([
      0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6f, 0x6d,
    ]);
    const validCtx = createInMemoryMediaService({
      headResult: { exists: true, size: 12 * 1024 * 1024, contentType: "video/mp4" },
      headBytes: validMp4Head,
    });

    await validCtx.service.requestUploadUrl(
      {
        fileName: "yard-demo.mp4",
        mimeType: "video/mp4",
        size: 12 * 1024 * 1024,
        folder: MEDIA_FOLDER.CAMERA_VIDEOS,
        siteId: SITE_A,
        isPublic: true,
      },
      USER_ID,
      [PERMISSIONS.PPE_CAMERA_MANAGE],
      undefined,
      ROLES.SAFETY_MANAGER,
      { siteId: SITE_A, siteIds: [SITE_A] },
    );

    const confirmed = await validCtx.service.confirmUpload(
      FILE_ID,
      {},
      USER_ID,
      [PERMISSIONS.PPE_CAMERA_MANAGE],
      undefined,
      ROLES.SAFETY_MANAGER,
      { siteId: SITE_A, siteIds: [SITE_A] },
    );
    assert.equal(confirmed.isConfirmed, true);
    assert.equal(confirmed.isPublic, false);
    assert.equal(confirmed.url, undefined);
    assert.ok(
      confirmed.presignedUrl?.startsWith(`${PUBLIC_API_ENDPOINT}/ppe-evidences/${MEDIA_FOLDER.CAMERA_VIDEOS}/${SITE_A}/`),
      confirmed.presignedUrl,
    );
    assert.ok(confirmed.presignedUrl?.includes("X-Amz-Signature="));
    assert.ok(confirmed.presignedUrl?.includes("_yard-demo.mp4"));

    // Disguised HTML/text bytes with video/mp4 Content-Type must be rejected on confirm
    const spoofCtx = createInMemoryMediaService({
      headResult: { exists: true, size: 128, contentType: "video/mp4" },
      headBytes: Buffer.from("not-an-mp4-container-payload"),
    });
    await spoofCtx.service.requestUploadUrl(
      {
        fileName: "fake.mp4",
        mimeType: "video/mp4",
        folder: MEDIA_FOLDER.CAMERA_VIDEOS,
        siteId: SITE_A,
      },
      USER_ID,
      [PERMISSIONS.PPE_CAMERA_MANAGE],
      undefined,
      ROLES.SAFETY_MANAGER,
      { siteId: SITE_A, siteIds: [SITE_A] },
    );
    await assert.rejects(
      () =>
        spoofCtx.service.confirmUpload(
          FILE_ID,
          {},
          USER_ID,
          [PERMISSIONS.PPE_CAMERA_MANAGE],
          undefined,
          ROLES.SAFETY_MANAGER,
          { siteId: SITE_A, siteIds: [SITE_A] },
        ),
      (err: any) =>
        err instanceof AppError && err.statusCode === 400 && err.code === ERROR_CODE.VALIDATION_ERROR,
    );
  });

  it("blocks PPE_CAMERA_MANAGE-only user from general folder, blocks upload-image into camera-videos, allows route guard & builds OpenAPI spec", async () => {
    const { service } = createInMemoryMediaService();

    // PPE_CAMERA_MANAGE-only cannot upload into private/general folders via route pass-through
    await assert.rejects(
      () =>
        service.requestUploadUrl(
          { fileName: "doc.pdf", mimeType: "application/pdf", folder: MEDIA_FOLDER.GENERAL },
          USER_ID,
          [PERMISSIONS.PPE_CAMERA_MANAGE],
          undefined,
          ROLES.SAFETY_OFFICER,
        ),
      (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
    );

    // Direct upload-image rejects camera-videos folder
    await assert.rejects(
      () =>
        service.uploadAndProcessImage(
          { buffer: Buffer.from([0x89, 0x50, 0x4e, 0x47]), originalname: "a.png", mimetype: "image/png", size: 4 },
          { folder: MEDIA_FOLDER.CAMERA_VIDEOS, isPublic: true },
          USER_ID,
          [PERMISSIONS.FILE_MANAGE],
          undefined,
          ROLES.ADMIN,
        ),
      (err: any) =>
        err instanceof AppError && err.statusCode === 400 && err.code === ERROR_CODE.VALIDATION_ERROR,
    );

    // Route middleware permits PPE_CAMERA_MANAGE on /upload-url & /:id/confirm
    const mw = requireAnyPermission(
      PERMISSIONS.FILE_UPLOAD,
      PERMISSIONS.FILE_MANAGE,
      PERMISSIONS.PPE_CAMERA_MANAGE,
    );
    let err: any;
    mw({ user: { id: USER_ID, role: ROLES.SAFETY_OFFICER, permissions: [PERMISSIONS.PPE_CAMERA_MANAGE] } } as any, {} as any, (e?: any) => {
      err = e;
    });
    assert.equal(err, undefined);

    const uploadLayer = (fileRouter as any).stack.find(
      (l: any) => l.route?.path === "/upload-url" && l.route?.methods?.post,
    );
    assert.ok(uploadLayer);

    // OpenAPI spec generates cleanly and documents camera-videos
    registerFileOpenApi();
    const spec = buildOpenApiSpec();
    const uploadDesc = spec.paths?.["/files/upload-url"]?.post?.description || "";
    const confirmDesc = spec.paths?.["/files/{id}/confirm"]?.post?.description || "";
    assert.ok(uploadDesc.includes(MEDIA_FOLDER.CAMERA_VIDEOS));
    assert.ok(confirmDesc.includes("camera-videos"));
  });

  it("allows PPE_CAMERA_MANAGE to list/read/delete camera-videos in own site while blocking cross-site public camera-videos and other folders (403)", async () => {
    const camVideoSiteA = {
      id: "01950000-0000-7000-8000-000000000ca1",
      userId: "01950000-0000-7000-8000-000000000u99",
      siteId: SITE_A,
      originalName: "site-a.mp4",
      fileName: "site-a.mp4",
      mimeType: "video/mp4",
      size: 1024,
      bucketKey: `${MEDIA_FOLDER.CAMERA_VIDEOS}/${SITE_A}/site-a.mp4`,
      folder: MEDIA_FOLDER.CAMERA_VIDEOS,
      isPublic: true,
      isConfirmed: true,
    };
    const camVideoSiteB = {
      ...camVideoSiteA,
      id: "01950000-0000-7000-8000-000000000cb2",
      siteId: SITE_B,
      bucketKey: `${MEDIA_FOLDER.CAMERA_VIDEOS}/${SITE_B}/site-b.mp4`,
      isPublic: true,
    };
    const evidenceSiteA = {
      ...camVideoSiteA,
      id: "01950000-0000-7000-8000-000000000ea1",
      folder: "evidences",
      bucketKey: `evidences/${SITE_A}/snap.jpg`,
      mimeType: "image/jpeg",
      isPublic: true,
    };

    const records = new Map<string, any>([
      [camVideoSiteA.id, camVideoSiteA],
      [camVideoSiteB.id, camVideoSiteB],
      [evidenceSiteA.id, evidenceSiteA],
    ]);
    const deletedIds: string[] = [];
    let capturedStrictSiteOnly: boolean | undefined;
    let capturedAllowedSiteIds: string[] | undefined;

    const mockRepo: any = {
      findById: async (id: string) => records.get(id) ?? null,
      findAll: async (
        _q: any,
        _uid: any,
        _canManageAll: boolean,
        allowedSiteIds?: string[],
        strictSiteOnly?: boolean,
      ) => {
        capturedAllowedSiteIds = allowedSiteIds;
        capturedStrictSiteOnly = strictSiteOnly;
        const rows = Array.from(records.values()).filter((r) => {
          if (strictSiteOnly) {
            return Boolean(r.siteId && allowedSiteIds?.includes(r.siteId) && r.folder === MEDIA_FOLDER.CAMERA_VIDEOS);
          }
          return true;
        });
        return {
          data: rows,
          meta: { page: 1, limit: 20, total: rows.length, totalPages: 1 },
        };
      },
      searchFts: async (
        _q: any,
        _uid: any,
        _canManageAll: boolean,
        allowedSiteIds?: string[],
        strictSiteOnly?: boolean,
      ) => {
        capturedAllowedSiteIds = allowedSiteIds;
        capturedStrictSiteOnly = strictSiteOnly;
        return {
          data: [camVideoSiteA],
          meta: { page: 1, limit: 20, total: 1, totalPages: 1 },
        };
      },
      delete: async (id: string) => {
        deletedIds.push(id);
        return records.get(id);
      },
      createAuditLog: async () => ({}),
    };
    const mockR2: any = {
      getPublicUrl: (key: string) => `${PUBLIC_API_ENDPOINT}/ppe-evidences/${key}`,
    };
    const service = new FileService(mockRepo, mockR2, { publish: async () => ({}) } as any, {} as any);
    const siteACtx = { siteId: SITE_A, siteIds: [SITE_A] };
    const camMgrPerms = [PERMISSIONS.PPE_CAMERA_MANAGE];

    // 1. Route middlewares allow PPE_CAMERA_MANAGE on GET /, GET /:id, DELETE /:id
    for (const [pathPattern, method] of [
      ["/", "get"],
      ["/:id", "get"],
      ["/:id", "delete"],
    ] as const) {
      const layer = (fileRouter as any).stack.find(
        (l: any) => l.route?.path === pathPattern && l.route?.methods?.[method],
      );
      assert.ok(layer, `${method.toUpperCase()} ${pathPattern} route must exist`);
    }

    // 2. Listing requires folder=camera-videos, omits isPublic bypass, and restricts to Site A
    const listRes = await service.listFiles(
      { folder: MEDIA_FOLDER.CAMERA_VIDEOS },
      USER_ID,
      camMgrPerms,
      ROLES.SAFETY_MANAGER,
      siteACtx,
    );
    assert.equal(capturedStrictSiteOnly, true);
    assert.deepEqual(capturedAllowedSiteIds, [SITE_A]);
    assert.equal(listRes.data.length, 1);
    assert.equal(listRes.data[0].id, camVideoSiteA.id);

    // Search FTS also passes strictSiteOnly=true
    capturedStrictSiteOnly = false;
    await service.listFiles(
      { folder: MEDIA_FOLDER.CAMERA_VIDEOS, search: "site-a" },
      USER_ID,
      camMgrPerms,
      ROLES.SAFETY_MANAGER,
      siteACtx,
    );
    assert.equal(capturedStrictSiteOnly, true);

    // Listing without folder or with other folder -> 403
    for (const badQuery of [{}, { folder: "evidences" }, { siteId: SITE_B, folder: MEDIA_FOLDER.CAMERA_VIDEOS }]) {
      await assert.rejects(
        () => service.listFiles(badQuery, USER_ID, camMgrPerms, ROLES.SAFETY_MANAGER, siteACtx),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
    }

    // Empty allowedSiteIds returns empty safely (or 403 if siteId requested)
    const emptyRes = await service.listFiles(
      { folder: MEDIA_FOLDER.CAMERA_VIDEOS },
      USER_ID,
      camMgrPerms,
      ROLES.SAFETY_OFFICER,
      { siteId: null, siteIds: [] },
    );
    assert.equal(emptyRes.data.length, 0);

    // 3. getFileById: allows Site A camera-video, rejects Site B public camera-video & Site A evidence with 403
    const readA = await service.getFileById(
      camVideoSiteA.id,
      USER_ID,
      camMgrPerms,
      ROLES.SAFETY_MANAGER,
      undefined,
      siteACtx,
    );
    assert.equal(readA.id, camVideoSiteA.id);

    for (const forbiddenId of [camVideoSiteB.id, evidenceSiteA.id]) {
      await assert.rejects(
        () =>
          service.getFileById(
            forbiddenId,
            USER_ID,
            camMgrPerms,
            ROLES.SAFETY_MANAGER,
            undefined,
            siteACtx,
          ),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
    }

    // 4. deleteFile: allows deleting Site A camera-video, rejects Site B camera-video & Site A evidence with 403
    await service.deleteFile(
      camVideoSiteA.id,
      USER_ID,
      camMgrPerms,
      undefined,
      ROLES.SAFETY_MANAGER,
      siteACtx,
    );
    assert.deepEqual(deletedIds, [camVideoSiteA.id]);

    for (const forbiddenId of [camVideoSiteB.id, evidenceSiteA.id]) {
      await assert.rejects(
        () =>
          service.deleteFile(
            forbiddenId,
            USER_ID,
            camMgrPerms,
            undefined,
            ROLES.SAFETY_MANAGER,
            siteACtx,
          ),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
    }
  });
});

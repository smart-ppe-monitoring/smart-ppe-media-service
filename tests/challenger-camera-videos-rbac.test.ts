import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { FileService } from "../src/modules/files/file.service";
import { FileRepository } from "../src/modules/files/file.repository";
import { MEDIA_FOLDER } from "../src/common/constants/media.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { ROLES } from "../src/common/constants/role.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { AppError } from "../src/common/errors/app-error";

const SITE_A = "01950000-0000-7000-8000-000000000a01";
const SITE_B = "01950000-0000-7000-8000-000000000b02";
const ACTOR_A = "01950000-0000-7000-8000-000000000u01";
const OTHER_B = "01950000-0000-7000-8000-000000000u02";

const camVideoSiteA = {
  id: "01950000-0000-7000-8000-000000000ca1",
  userId: ACTOR_A,
  siteId: SITE_A,
  originalName: "cam-a.mp4",
  fileName: "cam-a.mp4",
  mimeType: "video/mp4",
  size: 2048,
  bucketKey: `${MEDIA_FOLDER.CAMERA_VIDEOS}/${SITE_A}/cam-a.mp4`,
  folder: MEDIA_FOLDER.CAMERA_VIDEOS,
  isPublic: true,
  isConfirmed: true,
};

const camVideoSiteB = {
  id: "01950000-0000-7000-8000-000000000cb2",
  userId: OTHER_B,
  siteId: SITE_B,
  originalName: "cam-b.mp4",
  fileName: "cam-b.mp4",
  mimeType: "video/mp4",
  size: 4096,
  bucketKey: `${MEDIA_FOLDER.CAMERA_VIDEOS}/${SITE_B}/cam-b.mp4`,
  folder: MEDIA_FOLDER.CAMERA_VIDEOS,
  isPublic: true,
  isConfirmed: true,
};

const evidenceSiteA = {
  id: "01950000-0000-7000-8000-000000000ea1",
  userId: ACTOR_A,
  siteId: SITE_A,
  originalName: "ev-a.jpg",
  fileName: "ev-a.jpg",
  mimeType: "image/jpeg",
  size: 1024,
  bucketKey: `evidences/${SITE_A}/ev-a.jpg`,
  folder: "evidences",
  isPublic: false,
  isConfirmed: true,
};

const camVideoNoSite = {
  ...camVideoSiteA,
  id: "01950000-0000-7000-8000-000000000c00",
  userId: OTHER_B,
  siteId: null,
  bucketKey: `${MEDIA_FOLDER.CAMERA_VIDEOS}/global/cam-0.mp4`,
};

function flattenSql(node: unknown): string {
  if (node === null || node === undefined) return "";
  if (typeof node === "string" || typeof node === "number" || typeof node === "boolean") {
    return String(node);
  }
  if (Array.isArray(node)) return node.map(flattenSql).join(" ");
  if (typeof node === "object") {
    const obj = node as Record<string, unknown>;
    const parts: string[] = [];
    if (Array.isArray(obj.strings)) parts.push(obj.strings.join(" "));
    if (Array.isArray(obj.values)) parts.push(flattenSql(obj.values));
    if (typeof obj.sql === "string") parts.push(obj.sql);
    return parts.join(" ");
  }
  return "";
}

function createRealRepoWithFakeDb(rows: any[]) {
  let lastFindManyWhere: any = null;
  let lastFtsSql = "";

  const matchesPrismaWhere = (row: any, w: any): boolean => {
    if (!w || typeof w !== "object") return true;
    if (Array.isArray(w.AND)) return w.AND.every((c: any) => matchesPrismaWhere(row, c));
    if (Array.isArray(w.OR)) return w.OR.some((c: any) => matchesPrismaWhere(row, c));
    for (const [k, v] of Object.entries(w)) {
      if (v === undefined) continue;
      if (v === null) {
        if (row[k] !== null) return false;
      } else if (typeof v === "object" && v !== null && "in" in v) {
        if (!(v as any).in.includes(row[k])) return false;
      } else if (typeof v === "object" && v !== null && "startsWith" in v) {
        if (!String(row[k] || "").startsWith(String((v as any).startsWith))) return false;
      } else if (row[k] !== v) {
        return false;
      }
    }
    return true;
  };

  const mockDb: any = {
    $transaction: async (queries: any) => {
      if (Array.isArray(queries)) return Promise.all(queries);
      return queries(mockDb);
    },
    fileRecord: {
      findFirst: async ({ where }: any) =>
        rows.find((r) => matchesPrismaWhere({ deletedAt: null, ...r }, where)) ?? null,
      findMany: async ({ where }: any) => {
        lastFindManyWhere = where;
        return rows.filter((r) => matchesPrismaWhere({ deletedAt: null, ...r }, where));
      },
      count: async ({ where }: any) =>
        rows.filter((r) => matchesPrismaWhere({ deletedAt: null, ...r }, where)).length,
      update: async ({ where }: any) => rows.find((r) => r.id === where.id) ?? null,
    },
    auditLog: { create: async () => ({}) },
    $queryRaw: async (strings: TemplateStringsArray, ...values: unknown[]) => {
      const sqlText = `${strings.join(" ")} ${flattenSql(values)}`;
      lastFtsSql = sqlText;
      if (sqlText.includes("COUNT(*)")) {
        return [{ count: BigInt(0) }];
      }
      return [];
    },
  };

  const repo = new FileRepository(mockDb);
  const r2: any = { getPublicUrl: (key: string) => `https://cdn.local/${key}` };
  const service = new FileService(repo, r2, { publish: async () => ({}) } as any, {} as any);
  return {
    repo,
    service,
    getLastFindManyWhere: () => lastFindManyWhere,
    getLastFtsSql: () => lastFtsSql,
  };
}

describe("Challenger Media RBAC & Boundary Probes", () => {
  it("PPE_CAMERA_MANAGE-only enforces strict folder, siteId tampering, empty allowedSiteIds, and blocks cross-site isPublic in findAll & searchFts", async () => {
    const { service, getLastFindManyWhere, getLastFtsSql } = createRealRepoWithFakeDb([
      camVideoSiteA,
      camVideoSiteB,
      camVideoNoSite,
      evidenceSiteA,
    ]);
    const perms = [PERMISSIONS.PPE_CAMERA_MANAGE];
    const siteACtx = { siteId: SITE_A, siteIds: [SITE_A] };

    // 1. folder omitted, folder=evidences, folder=CAMERA-VIDEOS -> 403
    for (const badQuery of [{}, { folder: "evidences" }, { folder: "CAMERA-VIDEOS" }]) {
      await assert.rejects(
        () => service.listFiles(badQuery, ACTOR_A, perms, ROLES.SAFETY_OFFICER, siteACtx),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
    }

    // 2. siteId tampering (?siteId=siteB) -> 403
    await assert.rejects(
      () =>
        service.listFiles(
          { folder: MEDIA_FOLDER.CAMERA_VIDEOS, siteId: SITE_B },
          ACTOR_A,
          perms,
          ROLES.SAFETY_OFFICER,
          siteACtx,
        ),
      (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
    );

    // 3. empty allowedSiteIds -> empty 200 on list, 403 on siteId param, 403 on getFileById/deleteFile even for siteId=null
    const emptyList = await service.listFiles(
      { folder: MEDIA_FOLDER.CAMERA_VIDEOS },
      ACTOR_A,
      perms,
      ROLES.SAFETY_OFFICER,
      { siteId: null, siteIds: [] },
    );
    assert.equal(emptyList.data.length, 0);

    await assert.rejects(
      () =>
        service.getFileById(
          camVideoNoSite.id,
          ACTOR_A,
          perms,
          ROLES.SAFETY_OFFICER,
          undefined,
          { siteId: null, siteIds: [] },
        ),
      (err: any) => err instanceof AppError && err.statusCode === 403,
    );

    // 4. findAll omits isPublic: true bypass when strictSiteOnly=true
    const listA = await service.listFiles(
      { folder: MEDIA_FOLDER.CAMERA_VIDEOS },
      ACTOR_A,
      perms,
      ROLES.SAFETY_OFFICER,
      siteACtx,
    );
    assert.deepEqual(
      listA.data.map((f) => f.id),
      [camVideoSiteA.id],
    );
    assert.equal(JSON.stringify(getLastFindManyWhere()).includes("isPublic"), false);

    // 5. searchFts omits f.is_public = true bypass when strictSiteOnly=true
    await service.listFiles(
      { folder: MEDIA_FOLDER.CAMERA_VIDEOS, search: "cam" },
      ACTOR_A,
      perms,
      ROLES.SAFETY_OFFICER,
      siteACtx,
    );
    const ftsSql = getLastFtsSql();
    assert.ok(ftsSql.includes("f.site_id IN"));
    assert.equal(ftsSql.includes("f.is_public = true"), false);

    // 6. Cross-site DELETE /files/:id -> 403
    await assert.rejects(
      () => service.deleteFile(camVideoSiteB.id, ACTOR_A, perms, undefined, ROLES.SAFETY_OFFICER, siteACtx),
      (err: any) => err instanceof AppError && err.statusCode === 403,
    );
  });

  it("BUG REPRO: SAFETY_MANAGER with [FILE_READ, FILE_UPLOAD, PPE_CAMERA_MANAGE] (per seed.ts) in Site A must NOT leak Site B public camera-videos via listFiles or getFileById", async () => {
    const { service } = createRealRepoWithFakeDb([camVideoSiteA, camVideoSiteB, evidenceSiteA]);
    // Exact camera/file permissions of SAFETY_MANAGER in smart-ppe-identity-service/prisma/seed.ts
    const safetyManagerPerms = [
      PERMISSIONS.PPE_CAMERA_MANAGE,
      PERMISSIONS.FILE_READ,
      PERMISSIONS.FILE_UPLOAD,
    ];
    const siteACtx = { siteId: SITE_A, siteIds: [SITE_A] };

    // fe-ppe listCameraVideos() calls GET /files?folder=camera-videos without siteId
    const res = await service.listFiles(
      { folder: MEDIA_FOLDER.CAMERA_VIDEOS },
      ACTOR_A,
      safetyManagerPerms,
      ROLES.SAFETY_MANAGER,
      siteACtx,
    );

    assert.deepEqual(
      res.data.map((f) => f.id),
      [camVideoSiteA.id],
      "Site A SAFETY_MANAGER must NOT receive Site B camera-videos when listing folder=camera-videos",
    );

    await assert.rejects(
      () =>
        service.getFileById(
          camVideoSiteB.id,
          ACTOR_A,
          safetyManagerPerms,
          ROLES.SAFETY_MANAGER,
          undefined,
          siteACtx,
        ),
      (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
    );
  });
});

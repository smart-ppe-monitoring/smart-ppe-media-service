import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { FileRepository } from "../src/modules/files/file.repository";
import { FileService } from "../src/modules/files/file.service";
import { R2Service } from "../src/common/services/r2.service";
import { EventBusService } from "../src/common/services/event-bus.service";
import { EVENT_BUS_CONSTANTS } from "../src/common/constants/event.constant";
import { envSchema } from "../src/config/env.config";
import { AppError } from "../src/common/errors/app-error";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { PERMISSIONS } from "../src/common/constants/permission.constant";

describe("MED-P1-01: FileRepository this.db, Magic-Byte Validation, Creds Guard & Worker Lifecycle", () => {
  const userId = "01950000-0000-7000-8000-000000000301";
  const fileId = "01950000-0000-7000-8000-000000000302";

  it("FileRepository uses injected this.db across cleanup, GDPR, audit, delete, and searchFts (with BigInt coercion)", async () => {
    const calls: string[] = [];
    const mockDb: any = {
      $transaction: async (queriesOrFn: any) => {
        calls.push("$transaction");
        if (typeof queriesOrFn === "function") {
          return queriesOrFn(mockDb);
        }
        return [
          [
            {
              id: fileId,
              user_id: userId,
              site_id: null,
              original_name: "site.png",
              file_name: "site_1.png",
              mime_type: "image/png",
              size: BigInt(4096),
              bucket_key: "images/site_1.png",
              folder: "images",
              is_public: false,
              is_confirmed: true,
              metadata: {},
              created_at: new Date(),
              updated_at: new Date(),
              rank: 0.5,
            },
          ],
          [{ count: BigInt(1) }],
        ];
      },
      $queryRaw: async () => [],
      fileRecord: {
        findMany: async () => {
          calls.push("findMany");
          return [{ id: fileId, bucketKey: "k1" }];
        },
        update: async () => {
          calls.push("update");
          return { id: fileId };
        },
        updateMany: async () => {
          calls.push("updateMany");
          return { count: 1 };
        },
        deleteMany: async () => {
          calls.push("deleteMany");
          return { count: 1 };
        },
      },
      auditLog: {
        create: async () => {
          calls.push("auditLog.create");
          return { id: "aud-1" };
        },
      },
    };

    const repo = new FileRepository(mockDb);
    const searchRes = await repo.searchFts({ search: "site" }, userId, true);
    assert.equal(searchRes.data.length, 1);
    assert.equal(typeof searchRes.data[0].size, "number");
    assert.equal(searchRes.data[0].size, 4096);

    await repo.findUnconfirmedOlderThan(new Date());
    await repo.findSoftDeletedOlderThan(new Date());
    await repo.markCleanupPending([fileId]);
    await repo.findByUserId(userId);
    await repo.hardDeleteMany([fileId]);
    await repo.deleteByUserId(userId);
    await repo.delete(fileId);
    await repo.createAuditLog({
      actorId: userId,
      action: "TEST",
      targetType: "FILE",
      targetId: fileId,
    });

    assert.ok(calls.includes("$transaction"));
    assert.ok(calls.includes("findMany"));
    assert.ok(calls.includes("update"));
    assert.ok(calls.includes("updateMany"));
    assert.ok(calls.includes("deleteMany"));
    assert.ok(calls.includes("auditLog.create"));
  });

  it("confirmUpload enforces non-zero size, HeadObject contentType match, and magic bytes", async () => {
    const baseFile = {
      id: fileId,
      userId,
      siteId: null,
      bucketKey: `images/${userId}/photo.png`,
      mimeType: "image/png",
      size: 100,
      isConfirmed: false,
      isPublic: false,
    };

    const makeService = (headResult: any, headBytes: Buffer) => {
      const mockRepo: any = {
        findById: async () => ({ ...baseFile }),
        confirmUpload: async (_id: string, size?: number) => ({
          ...baseFile,
          size,
          isConfirmed: true,
        }),
        createAuditLog: async () => ({}),
      };
      const mockR2: any = {
        headObject: async () => headResult,
        getObjectHeadBytes: async () => headBytes,
        getPublicUrl: () => "https://cdn.example/photo.png",
      };
      return new FileService(mockRepo, mockR2, {} as any, {} as any);
    };

    // 1. Reject 0-byte upload
    await assert.rejects(
      () =>
        makeService({ exists: true, size: 0, contentType: "image/png" }, Buffer.alloc(0)).confirmUpload(
          fileId,
          { size: 123 },
          userId,
          [PERMISSIONS.FILE_UPLOAD],
        ),
      (err: any) => err instanceof AppError && err.statusCode === 400 && err.code === ERROR_CODE.VALIDATION_ERROR,
    );

    // 2. Reject SVG / unsupported contentType from storage
    await assert.rejects(
      () =>
        makeService(
          { exists: true, size: 120, contentType: "image/svg+xml" },
          Buffer.from("<svg></svg>"),
        ).confirmUpload(fileId, {}, userId, [PERMISSIONS.FILE_UPLOAD]),
      (err: any) => err instanceof AppError && err.statusCode === 400 && err.code === ERROR_CODE.VALIDATION_ERROR,
    );

    // 3. Reject MIME mismatch
    await assert.rejects(
      () =>
        makeService(
          { exists: true, size: 120, contentType: "application/pdf" },
          Buffer.from("%PDF-1.7"),
        ).confirmUpload(fileId, {}, userId, [PERMISSIONS.FILE_UPLOAD]),
      (err: any) => err instanceof AppError && err.statusCode === 400 && err.code === ERROR_CODE.VALIDATION_ERROR,
    );

    // 4. Reject SVG/HTML bytes masquerading as image/png
    await assert.rejects(
      () =>
        makeService(
          { exists: true, size: 120, contentType: "image/png" },
          Buffer.from("<html><script>alert(1)</script></html>"),
        ).confirmUpload(fileId, {}, userId, [PERMISSIONS.FILE_UPLOAD]),
      (err: any) => err instanceof AppError && err.statusCode === 400 && err.code === ERROR_CODE.VALIDATION_ERROR,
    );

    // 5. Accept valid PNG magic bytes
    const validPngHead = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]);
    const confirmed = await makeService(
      { exists: true, size: 2048, contentType: "image/png" },
      validPngHead,
    ).confirmUpload(fileId, {}, userId, [PERMISSIONS.FILE_UPLOAD]);
    assert.equal(confirmed.size, 2048);
  });

  it("envSchema and R2Service reject default MinIO credentials in production", () => {
    const defaultCredsProd = envSchema.safeParse({
      NODE_ENV: "production",
      MEDIA_DATABASE_URL: "postgresql://u:p@ppe-postgres:5432/ppe_media_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
      GATEWAY_INTERNAL_SECRET: "g".repeat(32),
      PPE_MINIO_ROOT_USER: "minio_admin",
      PPE_MINIO_ROOT_PASSWORD: "minio_admin_secret",
    });
    assert.equal(defaultCredsProd.success, false);

    const origNodeEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = "production";
    try {
      assert.throws(
        () =>
          new R2Service({
            endpoint: "http://ppe-minio:9000",
            bucketName: "ppe-evidences",
            accessKeyId: "minio_admin",
            secretAccessKey: "minio_admin_secret",
          }),
        /Object Storage credentials/i,
      );
    } finally {
      process.env.NODE_ENV = origNodeEnv;
    }
  });

  it("FileService wraps DB write and outbox publish in runInTransaction & EventBus exposes MEDIA_QUEUE_NAME + stopWorker", async () => {
    let txUsed = false;
    let publishedTx: any = null;
    const mockRepo: any = {
      runInTransaction: async (fn: any) => {
        txUsed = true;
        return fn(mockRepo, { __tx: true });
      },
      create: async (d: any) => ({ id: fileId, ...d }),
      createAuditLog: async () => ({}),
    };
    const mockR2: any = {
      getPresignedUploadUrl: async () => "https://minio/upload",
      getBucketName: () => "ppe-evidences",
    };
    const mockBus: any = {
      publish: async (_name: string, _payload: any, opts: any) => {
        publishedTx = opts?.tx;
        return { id: "evt-1" };
      },
    };

    const service = new FileService(mockRepo, mockR2, mockBus, {} as any);
    await service.requestUploadUrl(
      { fileName: "shot.png", mimeType: "image/png", size: 1024 },
      userId,
      [PERMISSIONS.FILE_UPLOAD],
    );

    assert.equal(txUsed, true);
    assert.deepEqual(publishedTx, { __tx: true });
    assert.equal(EVENT_BUS_CONSTANTS.MEDIA_QUEUE_NAME, "events-media-queue");

    const bus = new EventBusService({} as any);
    assert.equal(bus.startWorker(), null);
    await bus.stopWorker();
  });
});

import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { StorageCleanupSubscriber } from "../src/common/subscribers/storage-cleanup.subscriber";
import { FileRepository } from "../src/modules/files/file.repository";
import { MEDIA_FOLDER } from "../src/common/constants/media.constant";
import { prisma } from "../src/database/prisma.client";

function trackFile(subscriber: StorageCleanupSubscriber, fileId: string, key: string) {
  (subscriber as any).trackedUnconfirmedFiles.set(fileId, {
    fileId,
    key,
    bucket: "ppe-evidences",
    expiresAt: new Date(Date.now() - 1000).toISOString(),
  });
}

describe("Issue #3: StorageCleanupSubscriber preserves confirmed soft-deleted blobs & fails closed on DB/R2 errors", () => {
  it("preserves R2 blob when confirmed file was soft-deleted within upload expiry window (SEC-18 30-day retention)", async () => {
    const r2Deleted: string[] = [];
    const hardDeleted: string[] = [];
    const fileId = "01950000-0000-7000-8000-000000000101";
    const key = "evidences/site-1/confirmed-then-soft-deleted.jpg";

    const repo: any = {
      findById: async () => null, // Filtered out because deletedAt != null
      findByIdIncludingDeleted: async (id: string) => ({
        id,
        bucketKey: key,
        isConfirmed: true,
        deletedAt: new Date(),
      }),
      hardDeleteUnconfirmed: async (ids: string[]) => {
        hardDeleted.push(...ids);
        return { count: ids.length };
      },
      hardDeleteMany: async (ids: string[]) => {
        hardDeleted.push(...ids);
        return { count: ids.length };
      },
    };
    const r2: any = {
      deleteFile: async (k: string) => {
        r2Deleted.push(k);
      },
    };

    const subscriber = new StorageCleanupSubscriber({} as any, r2, repo);
    trackFile(subscriber, fileId, key);

    const ok = await subscriber.cleanupExpiredUnconfirmedFile(fileId);
    assert.equal(ok, true);
    assert.deepEqual(r2Deleted, [], "Must NEVER delete confirmed R2 object even after soft-delete");
    assert.deepEqual(hardDeleted, []);
    assert.equal(subscriber.getTrackedFiles().length, 0);
    subscriber.clear();
  });

  it("fails closed on transient DB error and never deletes live R2 objects (including camera-videos/*)", async () => {
    const r2Deleted: string[] = [];
    const fileId = "01950000-0000-7000-8000-000000000102";
    const key = "camera-videos/site-1/live-stream.mp4";

    const repo: any = {
      findByIdIncludingDeleted: async () => {
        throw new Error("Connection terminated due to connection timeout");
      },
    };
    const r2: any = {
      deleteFile: async (k: string) => {
        r2Deleted.push(k);
      },
    };

    const subscriber = new StorageCleanupSubscriber({} as any, r2, repo);
    trackFile(subscriber, fileId, key);

    const ok = await subscriber.cleanupExpiredUnconfirmedFile(fileId);
    assert.equal(ok, false);
    assert.deepEqual(r2Deleted, [], "DB outage must NOT cause R2 object deletion");
    assert.equal(subscriber.getTrackedFiles().length, 1, "Retains tracking entry for retry/safety");
    subscriber.clear();
  });

  it("returns false and does not call R2 delete when DB record does not exist", async () => {
    const r2Deleted: string[] = [];
    const fileId = "01950000-0000-7000-8000-000000000103";

    const repo: any = {
      findByIdIncludingDeleted: async () => null,
    };
    const r2: any = {
      deleteFile: async (k: string) => {
        r2Deleted.push(k);
      },
    };

    const subscriber = new StorageCleanupSubscriber({} as any, r2, repo);
    trackFile(subscriber, fileId, "evidences/missing.jpg");

    const ok = await subscriber.cleanupExpiredUnconfirmedFile(fileId);
    assert.equal(ok, false);
    assert.deepEqual(r2Deleted, []);
    assert.equal(subscriber.getTrackedFiles().length, 0);
    subscriber.clear();
  });

  it("aborts cleanup if confirmUpload wins atomic claim race, and preserves DB row if R2 delete fails", async () => {
    const fileId = "01950000-0000-7000-8000-000000000104";
    const key = "evidences/site-1/race-confirmed.jpg";
    const r2Deleted: string[] = [];

    // Race case: initially isConfirmed=false, claim fails because concurrent confirmUpload flipped it
    let calls = 0;
    const raceRepo: any = {
      findByIdIncludingDeleted: async () => {
        calls++;
        return {
          id: fileId,
          bucketKey: key,
          isConfirmed: calls > 1,
          deletedAt: null,
        };
      },
      claimExpiredUnconfirmedForCleanup: async () => false,
    };
    const raceSub = new StorageCleanupSubscriber(
      {} as any,
      {
        deleteFile: async (k: string) => {
          r2Deleted.push(k);
        },
      } as any,
      raceRepo,
    );
    trackFile(raceSub, fileId, key);
    const raceOk = await raceSub.cleanupExpiredUnconfirmedFile(fileId);
    assert.equal(raceOk, true);
    assert.deepEqual(r2Deleted, [], "Must abort R2 delete when concurrent confirmUpload wins");

    // Transient R2 failure: return false and keep DB row (so cron cleanupOrphanFiles retries later)
    const hardDeleted: string[] = [];
    const r2FailRepo: any = {
      findByIdIncludingDeleted: async () => ({
        id: fileId,
        bucketKey: key,
        isConfirmed: false,
        deletedAt: null,
      }),
      claimExpiredUnconfirmedForCleanup: async () => true,
      hardDeleteUnconfirmed: async (ids: string[]) => {
        hardDeleted.push(...ids);
        return { count: ids.length };
      },
    };
    const failSub = new StorageCleanupSubscriber(
      {} as any,
      {
        deleteFile: async () => {
          throw new Error("MinIO 503 SlowDown");
        },
      } as any,
      r2FailRepo,
    );
    trackFile(failSub, fileId, key);
    const failOk = await failSub.cleanupExpiredUnconfirmedFile(fileId);
    assert.equal(failOk, false);
    assert.deepEqual(hardDeleted, []);
    failSub.clear();
    raceSub.clear();
  });

  it("purgeUserMedia detaches userId from confirmed camera-videos streams and preserves their R2 blobs", async () => {
    const userId = "01950000-0000-7000-8000-000000000201";
    let detachedUser = "";
    const deletedKeys: string[] = [];
    const rows = [
      { id: "f-avatar", bucketKey: `avatars/${userId}/a.webp`, folder: MEDIA_FOLDER.AVATARS, isConfirmed: true },
      { id: "f-cam", bucketKey: `camera-videos/site-1/stream.mp4`, folder: MEDIA_FOLDER.CAMERA_VIDEOS, isConfirmed: true },
    ];

    const repo: any = {
      detachUserFromCameraVideos: async (uid: string) => {
        detachedUser = uid;
        // Simulate DB update clearing userId on confirmed camera-videos row
        rows.splice(1, 1);
        return { count: 1 };
      },
      findByUserId: async () => rows,
      deleteByUserId: async () => ({ count: rows.length }),
    };
    const r2: any = {
      deleteFiles: async (keys: string[]) => {
        deletedKeys.push(...keys);
      },
    };

    const subscriber = new StorageCleanupSubscriber({} as any, r2, repo);
    const purged = await subscriber.purgeUserMedia(userId);
    assert.equal(detachedUser, userId);
    assert.equal(purged, 1);
    assert.deepEqual(deletedKeys, [`avatars/${userId}/a.webp`]);
  });

  describe("Live DB: cleanupExpiredUnconfirmedFile with ppe_media_db (:5433)", () => {
    let dbAvailable = false;
    const createdIds: string[] = [];
    const suffix = crypto.randomUUID().slice(0, 8);

    before(async () => {
      try {
        await prisma.$queryRaw`SELECT 1`;
        dbAvailable = true;
      } catch {
        dbAvailable = false;
      }
    });

    after(async () => {
      if (createdIds.length > 0) {
        await prisma.fileRecord
          .deleteMany({ where: { id: { in: createdIds } } })
          .catch(() => {});
      }
      await prisma.$disconnect().catch(() => {});
    });

    it("deletes abandoned unconfirmed upload while keeping confirmed soft-deleted file intact", async (t) => {
      if (!dbAvailable) return t.skip("PostgreSQL unavailable");

      const repo = new FileRepository();
      const confirmedSoftDeleted = await repo.create({
        originalName: "evidence.jpg",
        fileName: `ev-${suffix}.jpg`,
        mimeType: "image/jpeg",
        size: 2048,
        bucketKey: `evidences/test-${suffix}/confirmed.jpg`,
        folder: MEDIA_FOLDER.IMAGES,
      });
      createdIds.push(confirmedSoftDeleted.id);
      await repo.confirmUpload(confirmedSoftDeleted.id, 2048);
      await repo.delete(confirmedSoftDeleted.id);

      const abandoned = await repo.create({
        originalName: "abandoned.jpg",
        fileName: `ab-${suffix}.jpg`,
        mimeType: "image/jpeg",
        size: 1024,
        bucketKey: `evidences/test-${suffix}/abandoned.jpg`,
        folder: MEDIA_FOLDER.GENERAL,
      });
      createdIds.push(abandoned.id);

      const deletedFromR2: string[] = [];
      const subscriber = new StorageCleanupSubscriber(
        {} as any,
        {
          deleteFile: async (k: string) => {
            deletedFromR2.push(k);
          },
        } as any,
        repo,
      );
      trackFile(subscriber, confirmedSoftDeleted.id, confirmedSoftDeleted.bucketKey);
      trackFile(subscriber, abandoned.id, abandoned.bucketKey);

      assert.equal(await subscriber.cleanupExpiredUnconfirmedFile(confirmedSoftDeleted.id), true);
      assert.equal(await subscriber.cleanupExpiredUnconfirmedFile(abandoned.id), true);

      assert.deepEqual(deletedFromR2, [abandoned.bucketKey]);
      assert.ok(await repo.findByIdIncludingDeleted(confirmedSoftDeleted.id), "Confirmed soft-deleted row stays for 30d retention");
      assert.equal(await repo.findByIdIncludingDeleted(abandoned.id), null, "Abandoned unconfirmed row is hard-deleted");
      subscriber.clear();
    });
  });
});

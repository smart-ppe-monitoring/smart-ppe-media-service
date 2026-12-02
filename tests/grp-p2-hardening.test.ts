import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { FileRepository } from "../src/modules/files/file.repository";
import { AppError } from "../src/common/errors/app-error";
import { ERROR_CODE } from "../src/common/errors/error-code";

describe("GRP-P2-02 Media Service Hardening", () => {
  it("FileRepository.confirmUpload and delete enforce atomic WHERE predicates and map P2025 conflicts/not-found", async () => {
    const capturedWheres: any[] = [];
    const repo = new FileRepository({
      fileRecord: {
        update: async ({ where }: any) => {
          capturedWheres.push(where);
          const err: any = new Error("Record not found");
          err.code = "P2025";
          throw err;
        },
      },
    } as any);

    await assert.rejects(
      () => repo.confirmUpload("file-1", 1024),
      (err: any) =>
        err instanceof AppError &&
        err.statusCode === 409 &&
        err.code === ERROR_CODE.IDEMPOTENCY_CONFLICT,
    );
    assert.deepStrictEqual(capturedWheres[0], {
      id: "file-1",
      isConfirmed: false,
      deletedAt: null,
    });

    await assert.rejects(
      () => repo.delete("file-2"),
      (err: any) =>
        err instanceof AppError &&
        err.statusCode === 404 &&
        err.code === ERROR_CODE.FILE_NOT_FOUND,
    );
    assert.deepStrictEqual(capturedWheres[1], {
      id: "file-2",
      deletedAt: null,
    });
  });

  it("findUnconfirmedOlderThan retries failed cleanup-pending unconfirmed rows immediately instead of waiting 30 days", async () => {
    const capturedArgs: any[] = [];
    const repo = new FileRepository({
      fileRecord: {
        findMany: async (args: any) => {
          capturedArgs.push(args);
          return [];
        },
      },
    } as any);

    const cutoff = new Date("2026-12-01T00:00:00Z");
    await repo.findUnconfirmedOlderThan(cutoff, 50);
    await repo.findSoftDeletedOlderThan(cutoff, 50);

    assert.equal(capturedArgs[0].where.isConfirmed, false);
    assert.ok(Array.isArray(capturedArgs[0].where.OR));
    assert.equal(capturedArgs[1].where.isConfirmed, true);
  });

  it("FileService uses full uuidv7() without 8-char collision slicing in transformExistingImage", () => {
    const src = fs.readFileSync(
      path.resolve(process.cwd(), "src/modules/files/file.service.ts"),
      "utf8",
    );
    assert.equal(src.includes("uuidv7().slice(0, 8)"), false);
    assert.equal(src.includes("slice(0, 16)"), false);
  });
});

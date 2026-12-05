import { Prisma, PrismaClient } from "@prisma/client-media";
import { prisma } from "../../database/prisma.client";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import { FileQueryDto } from "./file.dto";
import {
  calculatePaginationSkip,
  formatPaginationMeta,
} from "../../common/helpers/pagination.helper";
import { buildTsQuery, escapeSqlLike } from "../../common/helpers/fts.helper";
import { isUuid } from "../../common/helpers/uuid.helper";
import { MEDIA_FOLDER } from "../../common/constants/media.constant";

const fileSelect = {
  id: true,
  userId: true,
  siteId: true,
  originalName: true,
  fileName: true,
  mimeType: true,
  size: true,
  bucketKey: true,
  folder: true,
  isPublic: true,
  isConfirmed: true,
  metadata: true,
  createdAt: true,
  updatedAt: true,
} satisfies Prisma.FileRecordSelect;

/**
 * Biểu thức tính tsvector chuẩn hóa phục vụ Full-Text Search trên bảng file_records.
 * Biểu thức này khớp chính xác 100% với GIN index `idx_file_records_fts` trong CSDL PostgreSQL (SEC-26),
 * cho phép PostgreSQL thực thi Bitmap Index Scan thay vì Seq Scan trên toàn bộ bảng.
 */
export const FILE_RECORDS_FTS_VECTOR_EXPR = Prisma.sql`to_tsvector('simple', coalesce(f.original_name, '') || ' ' || coalesce(f.file_name, '') || ' ' || coalesce(f.folder, ''))`;

export class FileRepository {
  private db: PrismaClient;

  constructor(dbClient: PrismaClient | any = prisma) {
    this.db = dbClient;
  }

  /**
   * Thực thi tác vụ DB + Outbox trong cùng transaction PostgreSQL khi Prisma $transaction khả dụng.
   */
  async runInTransaction<T>(
    fn: (txRepo: FileRepository, tx?: any) => Promise<T>,
  ): Promise<T> {
    if (typeof this.db?.$transaction === "function") {
      return this.db.$transaction(async (tx: any) => {
        const txRepo = new FileRepository(tx);
        return fn(txRepo, tx);
      });
    }
    return fn(this, undefined);
  }

  async create(data: {
    userId?: string | null;
    siteId?: string | null;
    originalName: string;
    fileName: string;
    mimeType: string;
    size?: number | bigint;
    bucketKey: string;
    folder?: string;
    isPublic?: boolean;
    metadata?: Prisma.InputJsonValue;
  }) {
    const record = await this.db.fileRecord.create({
      data: {
        userId: data.userId,
        siteId: data.siteId ?? null,
        originalName: data.originalName,
        fileName: data.fileName,
        mimeType: data.mimeType,
        size: data.size !== undefined ? BigInt(data.size) : BigInt(0),
        bucketKey: data.bucketKey,
        folder: data.folder ?? "general",
        isPublic: data.isPublic ?? false,
        isConfirmed: false,
        metadata: data.metadata,
      },
      select: fileSelect,
    });
    return { ...record, size: Number(record.size) };
  }

  async findById(id: string) {
    const record = await this.db.fileRecord.findFirst({
      where: { id, deletedAt: null },
      select: fileSelect,
    });
    return record ? { ...record, size: Number(record.size) } : null;
  }

  /**
   * Tra cứu bản ghi tệp kể cả đã soft-delete (không lọc deletedAt: null) để tránh xóa nhầm R2 blob đang giữ retention SEC-18.
   */
  async findByIdIncludingDeleted(id: string) {
    const record = await this.db.fileRecord.findFirst({
      where: { id },
      select: { ...fileSelect, deletedAt: true },
    });
    return record ? { ...record, size: Number(record.size) } : null;
  }

  async findByBucketKey(bucketKey: string) {
    const record = await this.db.fileRecord.findUnique({
      where: { bucketKey },
      select: fileSelect,
    });
    return record ? { ...record, size: Number(record.size) } : null;
  }

  async confirmUpload(id: string, size?: number | bigint) {
    try {
      const updated = await this.db.fileRecord.update({
        where: { id, isConfirmed: false, deletedAt: null },
        data: {
          isConfirmed: true,
          ...(size !== undefined ? { size: BigInt(size) } : {}),
        },
        select: fileSelect,
      });
      return { ...updated, size: Number(updated.size) };
    } catch (err: any) {
      if (err?.code === "P2025") {
        throw new AppError(
          "Tệp tin đã được xác nhận trước đó hoặc đã bị xóa",
          409,
          ERROR_CODE.IDEMPOTENCY_CONFLICT,
        );
      }
      throw err;
    }
  }

  async findAll(
    query: FileQueryDto = {},
    currentUserId?: string,
    canManageAll = false,
    allowedSiteIds?: string[],
    strictSiteOnly = false,
  ) {
    const {
      folder,
      siteId,
      isPublic,
      mimeType,
      search,
      userId,
      sortBy = "createdAt",
      order = "desc",
      page = 1,
      limit = 20,
    } = query || {};

    let userFilter: Prisma.FileRecordWhereInput = {};
    if (canManageAll) {
      if (userId) userFilter = { userId };
    } else if (strictSiteOnly) {
      const siteOnlyClause: Prisma.FileRecordWhereInput =
        Array.isArray(allowedSiteIds) && allowedSiteIds.length > 0
          ? { siteId: { in: allowedSiteIds } }
          : { siteId: { in: [] } };
      userFilter = userId
        ? { AND: [siteOnlyClause, { userId }] }
        : siteOnlyClause;
    } else if (Array.isArray(allowedSiteIds) && allowedSiteIds.length > 0) {
      const orClauses: Prisma.FileRecordWhereInput[] = [
        { isPublic: true, folder: { not: MEDIA_FOLDER.CAMERA_VIDEOS } },
        { siteId: { in: allowedSiteIds } },
      ];
      if (currentUserId) {
        orClauses.unshift({ userId: currentUserId });
      }
      userFilter = userId
        ? { AND: [{ OR: orClauses }, { userId }] }
        : { OR: orClauses };
    } else {
      const nonCameraPublic: Prisma.FileRecordWhereInput = {
        isPublic: true,
        folder: { not: MEDIA_FOLDER.CAMERA_VIDEOS },
      };
      userFilter = currentUserId
        ? { OR: [{ userId: currentUserId }, nonCameraPublic] }
        : nonCameraPublic;
    }

    const conditions: Prisma.FileRecordWhereInput[] = [
      { deletedAt: null, isConfirmed: true },
      userFilter,
    ];

    if (siteId) {
      conditions.push({ siteId });
    }
    if (folder) {
      conditions.push({ folder });
    }
    if (isPublic !== undefined) {
      conditions.push({ isPublic });
    }
    if (mimeType) {
      conditions.push({ mimeType: { startsWith: mimeType } });
    }
    if (search) {
      conditions.push({
        OR: [
          { originalName: { contains: search, mode: "insensitive" } },
          { fileName: { contains: search, mode: "insensitive" } },
        ],
      });
    }

    const where: Prisma.FileRecordWhereInput = {
      AND: conditions,
    };

    const {
      skip,
      take,
      page: safePage,
      limit: safeLimit,
    } = calculatePaginationSkip(page, limit);

    const SORT_MAP: Record<string, Prisma.FileRecordOrderByWithRelationInput> =
      {
        createdAt: { createdAt: order },
        fileName: { fileName: order },
        size: { size: order },
      };
    const orderBy = SORT_MAP[sortBy] ?? { createdAt: order };

    const [data, total] = await this.db.$transaction([
      this.db.fileRecord.findMany({
        where,
        select: fileSelect,
        orderBy,
        skip,
        take,
      }),
      this.db.fileRecord.count({ where }),
    ]);

    const mappedData = data.map((f: any) => ({
      ...f,
      size: Number(f.size),
    }));

    return {
      data: mappedData,
      meta: formatPaginationMeta(safePage, safeLimit, total),
    };
  }

  /**
   * Tìm kiếm tệp tin bằng PostgreSQL Full-Text Search (tsvector, tsquery & GIN index)
   * Tự động xếp hạng độ liên quan qua hàm ts_rank
   */
  async searchFts(
    query: FileQueryDto,
    currentUserId?: string,
    canManageAll?: boolean,
    allowedSiteIds?: string[],
    strictSiteOnly = false,
  ) {
    const search = query.search?.trim();
    if (!search) {
      return this.findAll(
        query,
        currentUserId,
        canManageAll,
        allowedSiteIds,
        strictSiteOnly,
      );
    }

    const tsQuery = buildTsQuery(search, "prefix");
    if (!tsQuery) {
      return this.findAll(
        query,
        currentUserId,
        canManageAll,
        allowedSiteIds,
        strictSiteOnly,
      );
    }

    const {
      skip,
      take,
      page: safePage,
      limit: safeLimit,
    } = calculatePaginationSkip(query.page, query.limit);

    const whereConditions: Prisma.Sql[] = [
      Prisma.sql`f.deleted_at IS NULL`,
      Prisma.sql`f.is_confirmed = true`,
      Prisma.sql`${FILE_RECORDS_FTS_VECTOR_EXPR} @@ to_tsquery('simple', ${tsQuery})`,
    ];

    if (!canManageAll) {
      const validAllowedSites = (allowedSiteIds || []).filter((sid) =>
        isUuid(sid),
      );
      if (strictSiteOnly) {
        if (validAllowedSites.length > 0) {
          whereConditions.push(
            Prisma.sql`f.site_id IN (${Prisma.join(validAllowedSites.map((s) => Prisma.sql`${s}::uuid`))})`,
          );
        } else {
          whereConditions.push(Prisma.sql`1 = 0`);
        }

        if (query.userId) {
          if (isUuid(query.userId)) {
            whereConditions.push(Prisma.sql`f.user_id = ${query.userId}::uuid`);
          } else {
            whereConditions.push(Prisma.sql`1 = 0`);
          }
        }
      } else {
        // SEC-42: Validate UUID format to prevent PostgreSQL 22P02 syntax cast crashes on non-UUID subjects
        if (currentUserId && isUuid(currentUserId)) {
          if (validAllowedSites.length > 0) {
            whereConditions.push(
              Prisma.sql`((f.is_public = true AND f.folder <> ${MEDIA_FOLDER.CAMERA_VIDEOS}) OR f.user_id = ${currentUserId}::uuid OR f.site_id IN (${Prisma.join(validAllowedSites.map((s) => Prisma.sql`${s}::uuid`))}))`,
            );
          } else {
            whereConditions.push(
              Prisma.sql`((f.is_public = true AND f.folder <> ${MEDIA_FOLDER.CAMERA_VIDEOS}) OR f.user_id = ${currentUserId}::uuid)`,
            );
          }
        } else if (validAllowedSites.length > 0) {
          whereConditions.push(
            Prisma.sql`((f.is_public = true AND f.folder <> ${MEDIA_FOLDER.CAMERA_VIDEOS}) OR f.site_id IN (${Prisma.join(validAllowedSites.map((s) => Prisma.sql`${s}::uuid`))}))`,
          );
        } else {
          whereConditions.push(
            Prisma.sql`(f.is_public = true AND f.folder <> ${MEDIA_FOLDER.CAMERA_VIDEOS})`,
          );
        }

        if (query.userId && Array.isArray(allowedSiteIds) && allowedSiteIds.length > 0) {
          if (isUuid(query.userId)) {
            whereConditions.push(Prisma.sql`f.user_id = ${query.userId}::uuid`);
          } else {
            whereConditions.push(Prisma.sql`1 = 0`);
          }
        }
      }
    } else if (query.userId) {
      if (isUuid(query.userId)) {
        whereConditions.push(Prisma.sql`f.user_id = ${query.userId}::uuid`);
      } else {
        // query.userId is non-UUID: return 0 results safely without throwing 22P02 exception
        whereConditions.push(Prisma.sql`1 = 0`);
      }
    }

    if (query.siteId) {
      if (isUuid(query.siteId)) {
        whereConditions.push(Prisma.sql`f.site_id = ${query.siteId}::uuid`);
      } else {
        whereConditions.push(Prisma.sql`1 = 0`);
      }
    }

    if (query.folder) {
      whereConditions.push(Prisma.sql`f.folder = ${query.folder}`);
    }

    if (query.isPublic !== undefined) {
      whereConditions.push(Prisma.sql`f.is_public = ${query.isPublic}`);
    }

    if (query.mimeType) {
      // SEC-54: Escape SQL LIKE wildcards (%, _, \) to prevent wildcard injection in MIME filter
      const escapedMime = escapeSqlLike(query.mimeType);
      whereConditions.push(
        Prisma.sql`f.mime_type LIKE ${escapedMime + "%"} ESCAPE '\\'`,
      );
    }

    const whereClause = Prisma.sql`WHERE ${Prisma.join(whereConditions, " AND ")}`;

    try {
      const [rawFiles, countResult] = await this.db.$transaction([
        this.db.$queryRaw<
          Array<{
            id: string;
            user_id: string | null;
            site_id: string | null;
            original_name: string;
            file_name: string;
            mime_type: string;
            size: number | bigint;
            bucket_key: string;
            folder: string;
            is_public: boolean;
            is_confirmed: boolean;
            metadata: unknown;
            created_at: Date;
            updated_at: Date;
            rank: number;
          }>
        >`
          SELECT
            f.id, f.user_id, f.site_id, f.original_name, f.file_name, f.mime_type,
            f.size, f.bucket_key, f.folder, f.is_public, f.is_confirmed,
            f.metadata, f.created_at, f.updated_at,
            ts_rank(${FILE_RECORDS_FTS_VECTOR_EXPR}, to_tsquery('simple', ${tsQuery})) as rank
          FROM file_records f
          ${whereClause}
          ORDER BY rank DESC, f.created_at DESC
          OFFSET ${skip}
          LIMIT ${take}
        `,
        this.db.$queryRaw<Array<{ count: bigint }>>`
          SELECT COUNT(*)::bigint as count
          FROM file_records f
          ${whereClause}
        `,
      ]);

      const total = Number((countResult as any)[0]?.count ?? 0);
      const data = (rawFiles as any[]).map((f: any) => ({
        id: f.id,
        userId: f.user_id,
        siteId: f.site_id ?? null,
        originalName: f.original_name,
        fileName: f.file_name,
        mimeType: f.mime_type,
        size: Number(f.size),
        bucketKey: f.bucket_key,
        folder: f.folder,
        isPublic: f.is_public,
        isConfirmed: f.is_confirmed,
        metadata: f.metadata,
        createdAt: f.created_at,
        updatedAt: f.updated_at,
        user: f.user_id ? { id: f.user_id, fullName: null } : null,
      }));

      return {
        data,
        meta: formatPaginationMeta(safePage, safeLimit, total),
      };
    } catch (err: any) {
      // SEC-13: Chặn lỗi cú pháp FTS 42601 hoặc ngoại lệ truy vấn thô to_tsquery
      // làm sập HTTP 500; fallback an toàn về tìm kiếm tiêu chuẩn findAll
      console.warn(
        `[FileRepository] Full-Text Search query failed (${err?.code || err?.message}), falling back to standard findAll.`,
      );
      return this.findAll(
        query,
        currentUserId,
        canManageAll,
        allowedSiteIds,
        strictSiteOnly,
      );
    }
  }

  /**
   * Đảm bảo chỉ mục GIN cho Full-Text Search tồn tại trên bảng file_records (SEC-26).
   */
  async ensureFtsIndex(): Promise<void> {
    try {
      await this.db.$executeRawUnsafe(`
        CREATE INDEX IF NOT EXISTS "idx_file_records_fts" ON "file_records" USING gin (
          to_tsvector('simple', coalesce("original_name", '') || ' ' || coalesce("file_name", '') || ' ' || coalesce("folder", ''))
        );
      `);
    } catch {
      // Ignored when offline or in test environments
    }
  }

  async delete(id: string) {
    try {
      const deleted = await this.db.fileRecord.update({
        where: { id, deletedAt: null },
        data: {
          deletedAt: new Date(),
        },
        select: fileSelect,
      });
      return { ...deleted, size: Number(deleted.size) };
    } catch (err: any) {
      if (err?.code === "P2025") {
        throw new AppError(
          "Tệp tin không tồn tại hoặc đã bị xóa trước đó",
          404,
          ERROR_CODE.FILE_NOT_FOUND,
        );
      }
      throw err;
    }
  }

  createAuditLog(data: {
    actorId?: string;
    action: string;
    targetType: string;
    targetId: string;
    details?: Record<string, unknown> | null;
    ipAddress?: string;
    userAgent?: string;
  }) {
    return this.db.auditLog.create({
      data: {
        actorId: data.actorId,
        action: data.action,
        targetType: data.targetType,
        targetId: data.targetId,
        details: (data.details ?? Prisma.JsonNull) as Prisma.InputJsonValue,
        ipAddress: data.ipAddress,
        userAgent: data.userAgent,
      },
    });
  }

  async createDirectFile(data: {
    userId?: string | null;
    siteId?: string | null;
    originalName: string;
    fileName: string;
    mimeType: string;
    size: number | bigint;
    bucketKey: string;
    folder?: string;
    isPublic?: boolean;
    metadata?: Prisma.InputJsonValue;
  }) {
    const record = await this.db.fileRecord.create({
      data: {
        userId: data.userId,
        siteId: data.siteId ?? null,
        originalName: data.originalName,
        fileName: data.fileName,
        mimeType: data.mimeType,
        size: BigInt(data.size),
        bucketKey: data.bucketKey,
        folder: data.folder ?? "general",
        isPublic: data.isPublic ?? false,
        isConfirmed: true,
        metadata: data.metadata,
      },
      select: fileSelect,
    });
    return { ...record, size: Number(record.size) };
  }

  findUnconfirmedOlderThan(cutoff: Date, limit = 100) {
    return this.db.fileRecord.findMany({
      where: {
        isConfirmed: false,
        OR: [
          { deletedAt: null, createdAt: { lt: cutoff } },
          // Các bản ghi chưa xác nhận đã đánh dấu cleanup pending trước đó nhưng R2 lỗi: retry ở lần chạy kế tiếp thay vì kẹt 30 ngày
          { deletedAt: { not: null } },
        ],
      },
      take: limit,
      select: {
        id: true,
        bucketKey: true,
        createdAt: true,
      },
    });
  }

  findSoftDeletedOlderThan(cutoff: Date, limit = 100) {
    return this.db.fileRecord.findMany({
      where: {
        isConfirmed: true,
        deletedAt: { not: null, lt: cutoff },
      },
      take: limit,
      select: {
        id: true,
        bucketKey: true,
        deletedAt: true,
      },
    });
  }

  /**
   * Đánh dấu các bản ghi là CLEANUP_PENDING (soft-delete / cô lập) trong CSDL trước khi xóa blob lưu trữ vật lý (SEC-41).
   * Ngăn chặn người dùng đọc hoặc kích hoạt bản ghi trong thời gian dọn dẹp và chống mất tính nhất quán nếu tiến trình bị gián đoạn.
   */
  markCleanupPending(ids: string[]) {
    if (!ids || ids.length === 0) return Promise.resolve({ count: 0 });
    return this.db.fileRecord.updateMany({
      where: { id: { in: ids } },
      data: {
        deletedAt: new Date(),
      },
    });
  }

  hardDeleteMany(ids: string[]) {
    if (!ids || ids.length === 0) return Promise.resolve({ count: 0 });
    return this.db.fileRecord.deleteMany({
      where: { id: { in: ids } },
    });
  }

  async claimExpiredUnconfirmedForCleanup(id: string): Promise<boolean> {
    const res = await this.db.fileRecord.updateMany({
      where: { id, isConfirmed: false, deletedAt: null },
      data: { deletedAt: new Date() },
    });
    return res.count > 0;
  }

  hardDeleteUnconfirmed(ids: string[]) {
    if (!ids || ids.length === 0) return Promise.resolve({ count: 0 });
    return this.db.fileRecord.deleteMany({
      where: { id: { in: ids }, isConfirmed: false },
    });
  }

  detachUserFromCameraVideos(userId: string) {
    return this.db.fileRecord.updateMany({
      where: {
        userId,
        isConfirmed: true,
        folder: MEDIA_FOLDER.CAMERA_VIDEOS,
      },
      data: { userId: null },
    });
  }

  /**
   * SEC-63: Tìm danh sách tệp thuộc người dùng phục vụ xóa dữ liệu theo GDPR Article 17
   */
  findByUserId(userId: string) {
    return this.db.fileRecord.findMany({
      where: { userId },
      select: { id: true, bucketKey: true },
    });
  }

  /**
   * SEC-63: Xóa vĩnh viễn toàn bộ bản ghi tệp của người dùng theo GDPR Article 17
   */
  deleteByUserId(userId: string) {
    return this.db.fileRecord.deleteMany({
      where: { userId },
    });
  }
}

export const fileRepository = new FileRepository();

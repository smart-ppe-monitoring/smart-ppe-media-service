import path from "node:path";
import { uuidv7 } from "uuidv7";
import { Prisma } from "@prisma/client-media";
import { FileRepository, fileRepository } from "./file.repository";
import { R2Service } from "../../common/services/r2.service";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE, type ErrorCode } from "../../common/errors/error-code";
import { ROLES } from "../../common/constants/role.constant";
import { PERMISSIONS } from "../../common/constants/permission.constant";
import {
  AUDIT_ACTION,
  AUDIT_TARGET_TYPE,
  SYSTEM_TARGET_ID,
} from "../../common/constants/audit-log.constant";
import {
  STORAGE_CONFIG_KEYS,
  DEFAULT_ALLOWED_MIME_TYPES,
} from "../../common/constants/system-config.constant";
import { r2Config } from "../../config/r2.config";
import { envConfig } from "../../config/env.config";
import {
  RequestUploadUrlDto,
  UploadUrlResponseDto,
  ConfirmUploadDto,
  FileQueryDto,
  FileResponseDto,
  DownloadUrlResponseDto,
  InternalCameraVideoPresignResponseDto,
  DirectImageUploadDto,
  ImageTransformDto,
  CleanupResultDto,
} from "./file.dto";
import {
  eventBus,
  EventBusService,
} from "../../common/services/event-bus.service";
import { EVENT_NAMES } from "../../common/constants/event.constant";
import {
  ImageProcessingService,
  imageProcessingService,
} from "../../common/services/image-processing.service";
import {
  IMAGE_FORMAT,
  MEDIA_FOLDER,
  MEDIA_LIMITS,
  CAMERA_VIDEO_FALLBACK_SCOPE,
  ALLOWED_CAMERA_VIDEO_MIME_TYPES,
  ALLOWED_CAMERA_VIDEO_EXTENSIONS,
} from "../../common/constants/media.constant";

export interface FileSiteContext {
  siteId?: string | null;
  siteIds?: string[];
}

export class FileService {
  private readonly repository: FileRepository;
  private readonly r2Service: R2Service;
  private readonly eventBus: EventBusService;
  private readonly imageProcessor: ImageProcessingService;

  constructor(
    repository?: FileRepository,
    r2Service?: R2Service,
    eventBusService?: EventBusService,
    imageProcessor?: ImageProcessingService,
  ) {
    this.repository = repository || fileRepository;
    this.r2Service = r2Service || new R2Service();
    this.eventBus = eventBusService || eventBus;
    this.imageProcessor = imageProcessor || imageProcessingService;
  }

  private isGlobalAdmin(role?: string): boolean {
    return role === ROLES.ADMIN || role === "ADMIN";
  }

  private getAllowedSiteIds(siteContext?: FileSiteContext): string[] {
    if (!siteContext) return [];
    const set = new Set<string>();
    if (Array.isArray(siteContext.siteIds)) {
      for (const sid of siteContext.siteIds) {
        if (sid) set.add(sid);
      }
    }
    if (siteContext.siteId) {
      set.add(siteContext.siteId);
    }
    return Array.from(set);
  }

  private assertRequestedSiteAllowed(
    requestedSiteId: string | undefined,
    role?: string,
    siteContext?: FileSiteContext,
  ): void {
    if (!requestedSiteId || this.isGlobalAdmin(role) || siteContext === undefined) {
      return;
    }
    const allowedSiteIds = this.getAllowedSiteIds(siteContext);
    if (!allowedSiteIds.includes(requestedSiteId)) {
      throw new AppError(
        "Bạn không có quyền truy cập hoặc tải tệp cho công trường này",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }
  }

  /**
   * MED-P0-01: Phân quyền FILE_MANAGE theo phạm vi công trường.
   * - ADMIN (hoặc legacy call không truyền role/siteContext chỉ có FILE_MANAGE ở unit test cũ? Không: fail-closed nếu khác ADMIN).
   * - Non-Admin có FILE_MANAGE (ví dụ SAFETY_MANAGER) chỉ được quản lý tệp thuộc siteId nằm trong siteContext.siteIds/siteId.
   */
  private hasScopedFileManage(
    fileSiteId: string | null | undefined,
    role?: string,
    effectivePerms: string[] = [],
    siteContext?: FileSiteContext,
  ): boolean {
    if (this.isGlobalAdmin(role)) {
      return true;
    }
    if (!effectivePerms.includes(PERMISSIONS.FILE_MANAGE)) {
      return false;
    }
    if (!fileSiteId) {
      return false;
    }
    const allowedSiteIds = this.getAllowedSiteIds(siteContext);
    return allowedSiteIds.includes(fileSiteId);
  }

  private isCameraManageOnly(
    userPermissions: string[],
    role?: string,
  ): boolean {
    if (this.isGlobalAdmin(role)) {
      return false;
    }
    return (
      userPermissions.includes(PERMISSIONS.PPE_CAMERA_MANAGE) &&
      !userPermissions.includes(PERMISSIONS.FILE_READ) &&
      !userPermissions.includes(PERMISSIONS.FILE_MANAGE)
    );
  }

  private assertReadPermission(
    userId?: string,
    permissions?: string[],
    role?: string,
    allowCameraAccess = false,
  ): void {
    if (!userId || this.isGlobalAdmin(role)) {
      return;
    }
    if (
      Array.isArray(permissions) &&
      permissions.length > 0 &&
      !permissions.includes(PERMISSIONS.FILE_READ) &&
      !permissions.includes(PERMISSIONS.FILE_MANAGE) &&
      !(
        allowCameraAccess &&
        (permissions.includes(PERMISSIONS.PPE_CAMERA_MANAGE) ||
          permissions.includes(PERMISSIONS.PPE_CAMERA_READ))
      )
    ) {
      throw new AppError(
        "Bạn không có quyền đọc tệp tin",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }
  }

  private assertCameraVideoSiteAccess(
    file: { folder: string; siteId?: string | null },
    role?: string,
    userPermissions: string[] = [],
    siteContext?: FileSiteContext,
  ): { hasSiteAccess: boolean; canAccessCameraVideoInScope: boolean } {
    const canManageAll = this.isGlobalAdmin(role);
    const allowedSiteIds = this.getAllowedSiteIds(siteContext);
    const hasSiteAccess = Boolean(
      file.siteId && allowedSiteIds.includes(file.siteId),
    );
    const canManageInScope = this.hasScopedFileManage(
      file.siteId,
      role,
      userPermissions,
      siteContext,
    );
    const hasCameraPermission =
      userPermissions.includes(PERMISSIONS.PPE_CAMERA_MANAGE) ||
      userPermissions.includes(PERMISSIONS.PPE_CAMERA_READ);
    const canAccessCameraVideoInScope =
      file.folder === MEDIA_FOLDER.CAMERA_VIDEOS &&
      hasCameraPermission &&
      hasSiteAccess;

    // Khóa phạm vi công trường bắt buộc cho mọi tệp camera-videos (kể cả legacy row từng isPublic=true)
    if (
      file.folder === MEDIA_FOLDER.CAMERA_VIDEOS &&
      !canManageAll &&
      !canManageInScope &&
      !canAccessCameraVideoInScope
    ) {
      throw new AppError(
        "Bạn không có quyền truy cập video camera của công trường khác",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    return { hasSiteAccess, canAccessCameraVideoInScope };
  }

  private async resolveEffectivePermissions(
    userId?: string,
    permissions?: string[],
    role?: string,
  ): Promise<string[]> {
    // SEC-30: Đồng bộ quyền quản trị viên khi role là ADMIN dù permissions rỗng hoặc dùng wildcard
    if (role === ROLES.ADMIN || role === "ADMIN") {
      return [
        PERMISSIONS.FILE_READ,
        PERMISSIONS.FILE_UPLOAD,
        PERMISSIONS.FILE_MANAGE,
        PERMISSIONS.FILE_DELETE,
        ...(permissions || []),
      ];
    }
    if (permissions && permissions.length > 0) {
      return permissions;
    }
    if (userId) {
      return this.getUserPermissions(userId);
    }
    return [];
  }

  private async getUserPermissions(_userId: string): Promise<string[]> {
    return [];
  }

  private isMimeTypeAllowed(
    mimeType: string,
    allowedPatterns: readonly string[] | string[],
  ): boolean {
    const lowerMime = mimeType.toLowerCase().trim();

    // SEC-24: Chặn triệt để SVG và các định dạng XML vector có nguy cơ Stored XSS
    const cleanMime = lowerMime.split(";")[0].trim();
    if (
      cleanMime === "image/svg+xml" ||
      cleanMime === "image/svg" ||
      cleanMime === "text/xml-svg" ||
      cleanMime === "image/vnd.adobe.svg+xml" ||
      cleanMime.endsWith("+xml") ||
      cleanMime.includes("svg")
    ) {
      return false;
    }

    return allowedPatterns.some((pattern) => {
      const lowerPattern = pattern.toLowerCase().trim();
      if (lowerPattern.endsWith("/*")) {
        const prefix = lowerPattern.slice(0, -1);
        return lowerMime.startsWith(prefix);
      }
      if (lowerPattern.endsWith(".*")) {
        const prefix = lowerPattern.slice(0, -1);
        return lowerMime.startsWith(prefix);
      }
      return lowerMime === lowerPattern;
    });
  }

  /**
   * Kiểm tra magic bytes phần đầu tệp tin để phát hiện giả mạo MIME type (HTML/SVG disguised as raster image/PDF).
   */
  public validateUploadedMagicBytes(
    buffer: Buffer,
    declaredMime: string,
  ): boolean {
    if (!buffer || buffer.length === 0) {
      return false;
    }

    const normalized = declaredMime.split(";")[0].trim().toLowerCase();
    const canonicalMime = normalized === "image/jpg" ? "image/jpeg" : normalized;

    // Kiểm tra payload văn bản/XML/HTML/SVG giả mạo tệp ảnh hoặc PDF
    const headText = buffer
      .subarray(0, Math.min(buffer.length, 64))
      .toString("utf8")
      .replace(/^\uFEFF/, "")
      .trimStart()
      .toLowerCase();
    if (
      headText.startsWith("<svg") ||
      headText.startsWith("<!doctype html") ||
      headText.startsWith("<html") ||
      headText.startsWith("<script") ||
      headText.startsWith("<?xml")
    ) {
      return false;
    }

    switch (canonicalMime) {
      case "image/jpeg":
        return (
          buffer.length >= 3 &&
          buffer[0] === 0xff &&
          buffer[1] === 0xd8 &&
          buffer[2] === 0xff
        );
      case "image/png":
        return (
          buffer.length >= 8 &&
          buffer[0] === 0x89 &&
          buffer[1] === 0x50 &&
          buffer[2] === 0x4e &&
          buffer[3] === 0x47 &&
          buffer[4] === 0x0d &&
          buffer[5] === 0x0a &&
          buffer[6] === 0x1a &&
          buffer[7] === 0x0a
        );
      case "image/gif": {
        const sig = buffer.subarray(0, 6).toString("ascii");
        return sig === "GIF87a" || sig === "GIF89a";
      }
      case "image/webp":
        return (
          buffer.length >= 12 &&
          buffer.subarray(0, 4).toString("ascii") === "RIFF" &&
          buffer.subarray(8, 12).toString("ascii") === "WEBP"
        );
      case "image/tiff":
        return (
          buffer.length >= 4 &&
          ((buffer[0] === 0x49 &&
            buffer[1] === 0x49 &&
            buffer[2] === 0x2a &&
            buffer[3] === 0x00) ||
            (buffer[0] === 0x4d &&
              buffer[1] === 0x4d &&
              buffer[2] === 0x00 &&
              buffer[3] === 0x2a))
        );
      case "image/avif":
      case "video/mp4":
        return (
          buffer.length >= 12 &&
          buffer.subarray(4, 8).toString("ascii") === "ftyp"
        );
      case "application/pdf":
        return buffer.subarray(0, 5).toString("ascii") === "%PDF-";
      default:
        return true;
    }
  }

  private sanitizeFilename(filename: string): string {
    const ext = path.extname(filename).toLowerCase();
    const basename = path
      .basename(filename, ext)
      .toLowerCase()
      .replace(/[^a-z0-9_-]/g, "-")
      .replace(/-+/g, "-")
      .replace(/^-|-$/g, "");
    return `${basename || "file"}_${uuidv7()}${ext}`;
  }

  async requestUploadUrl(
    data: RequestUploadUrlDto,
    userId?: string,
    permissions?: string[],
    metadata?: { ipAddress?: string; userAgent?: string },
    role?: string,
    siteContext?: FileSiteContext,
  ): Promise<UploadUrlResponseDto> {
    const rawFolder = (data.folder || MEDIA_FOLDER.GENERAL).trim();
    const isCameraVideosFolder =
      rawFolder.toLowerCase() === MEDIA_FOLDER.CAMERA_VIDEOS;
    const folder = isCameraVideosFolder
      ? MEDIA_FOLDER.CAMERA_VIDEOS
      : rawFolder;

    // Kiểm tra quyền tải lên theo thư mục đích (camera-videos đòi PPE_CAMERA_MANAGE/FILE_MANAGE/ADMIN)
    if (isCameraVideosFolder) {
      const userPermissions = await this.resolveEffectivePermissions(
        userId,
        permissions,
        role,
      );
      const canUploadCameraVideo =
        this.isGlobalAdmin(role) ||
        userPermissions.includes(PERMISSIONS.PPE_CAMERA_MANAGE) ||
        userPermissions.includes(PERMISSIONS.FILE_MANAGE);
      if (!canUploadCameraVideo) {
        throw new AppError(
          "Bạn không có quyền tải video nguồn camera vào thư mục công khai (yêu cầu quyền PPE_CAMERA_MANAGE hoặc FILE_MANAGE)",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    } else if (userId) {
      const userPermissions = await this.resolveEffectivePermissions(
        userId,
        permissions,
        role,
      );
      const canUpload =
        this.isGlobalAdmin(role) ||
        userPermissions.includes(PERMISSIONS.FILE_UPLOAD) ||
        userPermissions.includes(PERMISSIONS.FILE_MANAGE);
      if (!canUpload) {
        throw new AppError(
          "Bạn không có quyền tải tệp lên hệ thống",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    this.assertRequestedSiteAllowed(data.siteId, role, siteContext);
    const allowedSiteIdsForDefault = this.getAllowedSiteIds(siteContext);
    if (
      isCameraVideosFolder &&
      !this.isGlobalAdmin(role) &&
      siteContext !== undefined &&
      !data.siteId &&
      allowedSiteIdsForDefault.length === 0
    ) {
      throw new AppError(
        "Tài khoản chưa được phân công công trường để tải video camera",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    if (
      isCameraVideosFolder &&
      !this.isGlobalAdmin(role) &&
      siteContext !== undefined &&
      !data.siteId &&
      !siteContext.siteId &&
      allowedSiteIdsForDefault.length > 1
    ) {
      throw new AppError(
        "Vui lòng chọn công trường cụ thể khi tải video camera",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const resolvedSiteId =
      data.siteId ??
      siteContext?.siteId ??
      (allowedSiteIdsForDefault.length === 1
        ? allowedSiteIdsForDefault[0]
        : null) ??
      null;

    // 1. Kiểm tra giới hạn dung lượng presigned (100MB)
    const maxFileSizeMb = MEDIA_LIMITS.MAX_PRESIGNED_UPLOAD_MB;
    const maxSizeBytes = MEDIA_LIMITS.MAX_PRESIGNED_UPLOAD_BYTES;
    if (data.size && data.size > maxSizeBytes) {
      throw new AppError(
        `Dung lượng tệp vượt quá giới hạn cấu hình cho phép (${maxFileSizeMb}MB)`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    // 2. Kiểm tra định dạng MIME type và phần mở rộng cho phép (SEC-24)
    const fileExt = path.extname(data.fileName).toLowerCase();
    if (fileExt === ".svg" || fileExt === ".svgz") {
      throw new AppError(
        "Tệp định dạng SVG không được phép tải lên hệ thống vì lý do bảo mật",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    if (isCameraVideosFolder) {
      const normalizedMime = data.mimeType.split(";")[0].trim().toLowerCase();
      if (
        !ALLOWED_CAMERA_VIDEO_MIME_TYPES.includes(normalizedMime as any) ||
        !ALLOWED_CAMERA_VIDEO_EXTENSIONS.includes(fileExt as any)
      ) {
        throw new AppError(
          "Thư mục 'camera-videos' chỉ chấp nhận tệp video MP4 (.mp4, MIME 'video/mp4')",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
    }

    const allowedMimeTypes = [...DEFAULT_ALLOWED_MIME_TYPES];
    if (!this.isMimeTypeAllowed(data.mimeType, allowedMimeTypes)) {
      throw new AppError(
        `Định dạng tệp '${data.mimeType}' không được hệ thống hỗ trợ`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    // 3. Thời gian sống của link upload
    const expiresIn = r2Config.presignedUrlExpiresIn;
    const effectiveMimeType = isCameraVideosFolder
      ? ALLOWED_CAMERA_VIDEO_MIME_TYPES[0]
      : data.mimeType;
    // Thư mục camera-videos luôn lưu private (isPublic=false); truy cập phát qua presigned URL ngắn hạn.
    const effectiveIsPublic = isCameraVideosFolder
      ? false
      : (data.isPublic ?? false);

    let storedFileName: string;
    let bucketKey: string;
    if (isCameraVideosFolder) {
      const cleanVideoBase =
        path
          .basename(data.fileName, fileExt)
          .toLowerCase()
          .replace(/[^a-z0-9_-]/g, "-")
          .replace(/-+/g, "-")
          .replace(/^-|-$/g, "")
          .slice(0, 80) || "video";
      storedFileName = `${uuidv7()}_${cleanVideoBase}.mp4`;
      const siteSegment = resolvedSiteId || CAMERA_VIDEO_FALLBACK_SCOPE;
      bucketKey = `${MEDIA_FOLDER.CAMERA_VIDEOS}/${siteSegment}/${storedFileName}`;
    } else {
      storedFileName = this.sanitizeFilename(data.fileName);
      bucketKey = `${folder}/${userId || "anonymous"}/${uuidv7()}_${storedFileName}`;
    }

    // SEC-65: Generate S3 presigned URL before inserting database record to prevent orphan DB row leaks if S3 fails
    const uploadUrl = await this.r2Service.getPresignedUploadUrl(
      bucketKey,
      effectiveMimeType,
      expiresIn,
    );

    const runWrite = async (repo: FileRepository, tx?: any) => {
      const fileRecord = await repo.create({
        userId,
        siteId: resolvedSiteId,
        originalName: data.fileName,
        fileName: storedFileName,
        mimeType: effectiveMimeType,
        size: data.size,
        bucketKey,
        folder,
        isPublic: effectiveIsPublic,
        metadata: (data.metadata ?? Prisma.JsonNull) as Prisma.InputJsonValue,
      });

      // Event-Driven Backbone: Publish file.uploaded_unconfirmed event (atomic with tx when available)
      const uploadExpiresAt = new Date(
        Date.now() + expiresIn * 1000,
      ).toISOString();
      if (typeof this.eventBus?.publish === "function") {
        // SEC-62: Resolve bucket dynamically from r2Service or config without hardcoded template-be-bucket fallback
        const targetBucket =
          (typeof this.r2Service.getBucketName === "function"
            ? this.r2Service.getBucketName()
            : undefined) ||
          r2Config.bucketName ||
          envConfig.s3?.bucket ||
          envConfig.minio?.bucketEvidences ||
          "smart-ppe-evidence";

        await this.eventBus
          .publish(
            EVENT_NAMES.FILE_UPLOADED_UNCONFIRMED,
            {
              fileId: fileRecord.id,
              key: bucketKey,
              bucket: targetBucket,
              expiresAt: uploadExpiresAt,
            },
            tx ? { tx } : undefined,
          )
          .catch((err) => {
            if (tx) throw err;
            console.warn(
              "[FileService] Failed to publish file.uploaded_unconfirmed event:",
              err?.message || err,
            );
          });
      }

      await repo.createAuditLog({
        actorId: userId,
        action: AUDIT_ACTION.REQUEST_FILE_UPLOAD,
        targetType: AUDIT_TARGET_TYPE.FILE,
        targetId: fileRecord.id,
        details: {
          bucketKey,
          originalName: data.fileName,
          isPublic: effectiveIsPublic,
        },
        ipAddress: metadata?.ipAddress,
        userAgent: metadata?.userAgent,
      });

      return fileRecord;
    };

    const fileRecord =
      typeof (this.repository as any).runInTransaction === "function"
        ? await (this.repository as any).runInTransaction(runWrite)
        : await runWrite(this.repository);

    return {
      fileId: fileRecord.id,
      uploadUrl,
      bucketKey,
      isPublic: fileRecord.isPublic,
      expiresIn,
    };
  }

  async confirmUpload(
    id: string,
    data: ConfirmUploadDto = {},
    userId?: string,
    permissions?: string[],
    metadata?: { ipAddress?: string; userAgent?: string },
    role?: string,
    siteContext?: FileSiteContext,
  ): Promise<FileResponseDto> {
    const file = await this.repository.findById(id);
    if (!file) {
      throw new AppError("Tệp không tồn tại", 404, ERROR_CODE.FILE_NOT_FOUND);
    }

    if (file.isConfirmed) {
      throw new AppError(
        "Tệp này đã được xác nhận tải lên trước đó",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    const userPermissions = await this.resolveEffectivePermissions(
      userId,
      permissions,
      role,
    );
    const isCameraVideoFile = file.folder === MEDIA_FOLDER.CAMERA_VIDEOS;
    if (
      !isCameraVideoFile &&
      !this.isGlobalAdmin(role) &&
      userId &&
      !userPermissions.includes(PERMISSIONS.FILE_UPLOAD) &&
      !userPermissions.includes(PERMISSIONS.FILE_MANAGE)
    ) {
      throw new AppError(
        "Bạn không có quyền xác nhận tệp ngoài thư mục camera-videos",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    const canManageInScope = this.hasScopedFileManage(
      file.siteId,
      role,
      userPermissions,
      siteContext,
    );
    const canManageCameraVideoInScope =
      isCameraVideoFile &&
      userPermissions.includes(PERMISSIONS.PPE_CAMERA_MANAGE) &&
      Boolean(
        file.siteId && this.getAllowedSiteIds(siteContext).includes(file.siteId),
      );
    // CRIT-01 Fix: File anonymous (userId === null) không được tự động match với caller; chỉ admin hoặc manager đúng site mới có thể xác nhận
    const isOwner = Boolean(file.userId && userId && file.userId === userId);

    if (!isOwner && !canManageInScope && !canManageCameraVideoInScope) {
      throw new AppError(
        "Bạn không có quyền xác nhận tệp này",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    // SEC-05: Xác thực sự tồn tại của tệp và lấy dung lượng thực tế từ Object Storage qua HeadObject
    const headInfo = await this.r2Service.headObject(file.bucketKey);
    if (!headInfo.exists) {
      throw new AppError(
        "Tệp tin chưa được tải lên hệ thống lưu trữ R2/S3",
        400,
        ERROR_CODE.NOT_FOUND,
      );
    }

    const rejectInvalidUpload = async (
      message: string,
      errorCode: ErrorCode = ERROR_CODE.VALIDATION_ERROR,
    ): Promise<never> => {
      if (typeof this.r2Service?.deleteFile === "function") {
        await this.r2Service.deleteFile(file.bucketKey).catch(() => {});
      }
      if (typeof this.repository?.delete === "function") {
        await this.repository.delete(id).catch(() => {});
      }
      throw new AppError(message, 400, errorCode);
    };

    const actualSize = headInfo.size;
    if (actualSize <= 0) {
      return rejectInvalidUpload("Tệp tin tải lên rỗng (0 bytes)");
    }

    const maxFileSizeMb = MEDIA_LIMITS.MAX_PRESIGNED_UPLOAD_MB;
    const maxSizeBytes = MEDIA_LIMITS.MAX_PRESIGNED_UPLOAD_BYTES;
    if (actualSize > maxSizeBytes) {
      return rejectInvalidUpload(
        `Dung lượng tệp thực tế (${Math.round(actualSize / 1024 / 1024)}MB) vượt quá giới hạn cấu hình cho phép (${maxFileSizeMb}MB)`,
      );
    }

    const normalizeMimeAlias = (raw: string): string => {
      const m = raw.split(";")[0].trim().toLowerCase();
      return m === "image/jpg" ? "image/jpeg" : m;
    };

    if (headInfo.contentType && headInfo.contentType.trim().length > 0) {
      const headMime = normalizeMimeAlias(headInfo.contentType);
      if (!this.isMimeTypeAllowed(headMime, [...DEFAULT_ALLOWED_MIME_TYPES])) {
        return rejectInvalidUpload(
          `Định dạng tệp lưu trữ '${headInfo.contentType}' không được hệ thống hỗ trợ`,
        );
      }
      if (file.mimeType && file.mimeType.trim().length > 0) {
        const declaredMime = normalizeMimeAlias(file.mimeType);
        if (headMime !== declaredMime) {
          return rejectInvalidUpload(
            `Định dạng tệp thực tế ('${headMime}') không khớp với định dạng khai báo ('${declaredMime}')`,
          );
        }
      }
    }

    if (typeof this.r2Service.getObjectHeadBytes === "function") {
      const headBytes = await this.r2Service.getObjectHeadBytes(
        file.bucketKey,
        64,
      );
      const effectiveMime = file.mimeType || headInfo.contentType || "";
      if (
        effectiveMime &&
        !this.validateUploadedMagicBytes(headBytes, effectiveMime)
      ) {
        return rejectInvalidUpload(
          "Nội dung tệp tin không khớp với định dạng khai báo hoặc chứa nội dung không hợp lệ",
        );
      }
    }

    // Luôn sử dụng kích thước thực tế từ HeadObject (tuyệt đối không fallback về size client báo)
    const finalSize = actualSize;
    const updated = await this.repository.confirmUpload(id, finalSize);

    await this.repository.createAuditLog({
      actorId: userId,
      action: AUDIT_ACTION.CONFIRM_FILE_UPLOAD,
      targetType: AUDIT_TARGET_TYPE.FILE,
      targetId: id,
      details: {
        bucketKey: file.bucketKey,
        size: finalSize,
        reportedSize: data?.size,
      },
      ipAddress: metadata?.ipAddress,
      userAgent: metadata?.userAgent,
    });

    const presignedUrl =
      isCameraVideoFile &&
      typeof this.r2Service?.getPresignedDownloadUrl === "function"
        ? await this.r2Service.getPresignedDownloadUrl(
            updated.bucketKey,
            MEDIA_LIMITS.CAMERA_VIDEO_PRESIGN_EXPIRES_IN,
            updated.originalName,
          )
        : undefined;

    return {
      ...updated,
      url: updated.isPublic
        ? this.r2Service.getPublicUrl(updated.bucketKey)
        : undefined,
      ...(presignedUrl ? { presignedUrl } : {}),
    };
  }

  async getFileById(
    id: string,
    userId?: string,
    permissions?: string[],
    role?: string,
    metadata?: { ipAddress?: string; userAgent?: string },
    siteContext?: FileSiteContext,
  ): Promise<FileResponseDto> {
    this.assertReadPermission(userId, permissions, role, true);

    const file = await this.repository.findById(id);
    if (!file) {
      throw new AppError("Tệp không tồn tại", 404, ERROR_CODE.FILE_NOT_FOUND);
    }

    const userPermissions = await this.resolveEffectivePermissions(
      userId,
      permissions,
      role,
    );
    const cameraManageOnly = this.isCameraManageOnly(userPermissions, role);
    const canManageInScope = this.hasScopedFileManage(
      file.siteId,
      role,
      userPermissions,
      siteContext,
    );
    const { canAccessCameraVideoInScope } = this.assertCameraVideoSiteAccess(
      file,
      role,
      userPermissions,
      siteContext,
    );

    if (cameraManageOnly && !canAccessCameraVideoInScope) {
      throw new AppError(
        "Bạn không có quyền truy cập tệp tin này",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    // SEC-55: Enforce isConfirmed verification and strict ownership check
    // Unconfirmed files must not expose internal storage keys and metadata to unauthorized callers
    if (file.isConfirmed === false) {
      if (!userId) {
        throw new AppError(
          "Tệp chưa được xác nhận hoàn tất tải lên",
          400,
          ERROR_CODE.BAD_REQUEST,
        );
      }

      const isOwner = Boolean(file.userId && userId && file.userId === userId);

      if (!isOwner && !canManageInScope && !canAccessCameraVideoInScope) {
        throw new AppError(
          "Tệp chưa được xác nhận hoàn tất tải lên",
          400,
          ERROR_CODE.BAD_REQUEST,
        );
      }
    }

    if (!file.isPublic) {
      if (!userId) {
        throw new AppError(
          "Vui lòng đăng nhập để truy cập tệp riêng tư này",
          401,
          ERROR_CODE.UNAUTHORIZED,
        );
      }

      const isOwner = Boolean(file.userId && userId && file.userId === userId);

      if (!isOwner && !canManageInScope && !canAccessCameraVideoInScope) {
        throw new AppError(
          "Bạn không có quyền truy cập tệp riêng tư này",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    // SEC-32: Audit logging for sensitive media read operations
    if (typeof this.repository?.createAuditLog === "function") {
      await this.repository.createAuditLog({
        actorId: userId,
        action: AUDIT_ACTION.READ_FILE,
        targetType: AUDIT_TARGET_TYPE.FILE,
        targetId: file.id,
        details: {
          bucketKey: file.bucketKey,
          fileName: file.fileName,
          isPublic: file.isPublic,
        },
        ipAddress: metadata?.ipAddress,
        userAgent: metadata?.userAgent,
      });
    }

    const presignedUrl =
      file.folder === MEDIA_FOLDER.CAMERA_VIDEOS &&
      file.isConfirmed &&
      typeof this.r2Service?.getPresignedDownloadUrl === "function"
        ? await this.r2Service.getPresignedDownloadUrl(
            file.bucketKey,
            MEDIA_LIMITS.CAMERA_VIDEO_PRESIGN_EXPIRES_IN,
            file.originalName,
          )
        : undefined;

    return {
      ...file,
      url:
        file.isPublic && file.isConfirmed
          ? this.r2Service.getPublicUrl(file.bucketKey)
          : undefined,
      ...(presignedUrl ? { presignedUrl } : {}),
    };
  }

  async getPresignedDownloadUrl(
    id: string,
    userId?: string,
    permissions?: string[],
    role?: string,
    metadata?: { ipAddress?: string; userAgent?: string },
    siteContext?: FileSiteContext,
  ): Promise<DownloadUrlResponseDto> {
    this.assertReadPermission(userId, permissions, role, true);

    const file = await this.repository.findById(id);
    if (!file) {
      throw new AppError("Tệp không tồn tại", 404, ERROR_CODE.FILE_NOT_FOUND);
    }

    if (!file.isConfirmed) {
      throw new AppError(
        "Tệp chưa hoàn tất tải lên hoặc chưa được xác nhận",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    const userPermissions = await this.resolveEffectivePermissions(
      userId,
      permissions,
      role,
    );
    const cameraManageOnly = this.isCameraManageOnly(userPermissions, role);
    const canManageInScope = this.hasScopedFileManage(
      file.siteId,
      role,
      userPermissions,
      siteContext,
    );
    const { canAccessCameraVideoInScope } = this.assertCameraVideoSiteAccess(
      file,
      role,
      userPermissions,
      siteContext,
    );

    if (cameraManageOnly && !canAccessCameraVideoInScope) {
      throw new AppError(
        "Bạn không có quyền tải tệp tin này",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    if (!file.isPublic) {
      if (!userId) {
        throw new AppError(
          "Vui lòng đăng nhập để tải tệp riêng tư này",
          401,
          ERROR_CODE.UNAUTHORIZED,
        );
      }

      const isOwner = Boolean(file.userId && userId && file.userId === userId);

      if (!isOwner && !canManageInScope && !canAccessCameraVideoInScope) {
        throw new AppError(
          "Bạn không có quyền tải tệp riêng tư này",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    const expiresIn =
      file.folder === MEDIA_FOLDER.CAMERA_VIDEOS
        ? MEDIA_LIMITS.CAMERA_VIDEO_PRESIGN_EXPIRES_IN
        : 3600;

    const downloadUrl = await this.r2Service.getPresignedDownloadUrl(
      file.bucketKey,
      expiresIn,
      file.originalName,
    );

    // SEC-32: Audit logging for sensitive media presigned download URL generation
    if (typeof this.repository?.createAuditLog === "function") {
      await this.repository.createAuditLog({
        actorId: userId,
        action: AUDIT_ACTION.DOWNLOAD_FILE,
        targetType: AUDIT_TARGET_TYPE.FILE,
        targetId: file.id,
        details: {
          bucketKey: file.bucketKey,
          fileName: file.originalName,
          isPublic: file.isPublic,
        },
        ipAddress: metadata?.ipAddress,
        userAgent: metadata?.userAgent,
      });
    }

    return {
      downloadUrl,
      expiresIn,
      fileName: file.originalName,
    };
  }

  async getInternalCameraVideoPresign(
    id: string,
    expectedSiteId?: string,
  ): Promise<InternalCameraVideoPresignResponseDto> {
    const file = await this.repository.findById(id);
    if (!file || file.folder !== MEDIA_FOLDER.CAMERA_VIDEOS) {
      throw new AppError(
        "Không tìm thấy video camera",
        404,
        ERROR_CODE.FILE_NOT_FOUND,
      );
    }

    if (!file.isConfirmed) {
      throw new AppError(
        "Video camera chưa hoàn tất tải lên hoặc chưa được xác nhận",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    if (expectedSiteId && file.siteId !== expectedSiteId) {
      throw new AppError(
        "Video camera không thuộc công trường yêu cầu",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    const expiresIn = MEDIA_LIMITS.CAMERA_VIDEO_PRESIGN_EXPIRES_IN;
    const internalUrl =
      typeof this.r2Service.getInternalPresignedDownloadUrl === "function"
        ? await this.r2Service.getInternalPresignedDownloadUrl(
            file.bucketKey,
            expiresIn,
            file.originalName,
          )
        : await this.r2Service.getPresignedDownloadUrl(
            file.bucketKey,
            expiresIn,
            file.originalName,
          );
    const presignedUrl = await this.r2Service.getPresignedDownloadUrl(
      file.bucketKey,
      expiresIn,
      file.originalName,
    );

    return {
      fileId: file.id,
      siteId: file.siteId ?? null,
      bucketKey: file.bucketKey,
      originalName: file.originalName,
      expiresIn,
      internalUrl,
      presignedUrl,
    };
  }

  async listFiles(
    query: FileQueryDto,
    userId?: string,
    permissions?: string[],
    role?: string,
    siteContext?: FileSiteContext,
  ) {
    this.assertReadPermission(userId, permissions, role, true);
    this.assertRequestedSiteAllowed(query.siteId, role, siteContext);

    const userPermissions = await this.resolveEffectivePermissions(
      userId,
      permissions,
      role,
    );
    const canManageAll = this.isGlobalAdmin(role);
    const hasFileManage = userPermissions.includes(PERMISSIONS.FILE_MANAGE);
    const cameraManageOnly = this.isCameraManageOnly(userPermissions, role);

    if (cameraManageOnly && query.folder !== MEDIA_FOLDER.CAMERA_VIDEOS) {
      throw new AppError(
        "Bạn chỉ có quyền xem danh sách tệp trong thư mục camera-videos",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    const isScopedCameraVideoList =
      !canManageAll &&
      !hasFileManage &&
      query.folder === MEDIA_FOLDER.CAMERA_VIDEOS;

    const strictSiteOnly = cameraManageOnly || isScopedCameraVideoList;

    const allowedSiteIds =
      !canManageAll && (hasFileManage || strictSiteOnly)
        ? this.getAllowedSiteIds(siteContext)
        : undefined;

    if (strictSiteOnly && (!allowedSiteIds || allowedSiteIds.length === 0)) {
      return {
        data: [],
        meta: {
          page: query.page || 1,
          limit: query.limit || 20,
          total: 0,
          totalPages: 0,
        },
      };
    }

    const result =
      query.search?.trim() && typeof this.repository.searchFts === "function"
        ? await this.repository.searchFts(
            query,
            userId,
            canManageAll,
            allowedSiteIds,
            strictSiteOnly,
          )
        : await this.repository.findAll(
            query,
            userId,
            canManageAll,
            allowedSiteIds,
            strictSiteOnly,
          );

    const mappedData = result.data.map((file) => ({
      ...file,
      url: file.isPublic
        ? this.r2Service.getPublicUrl(file.bucketKey)
        : undefined,
    }));

    return {
      data: mappedData,
      meta: result.meta,
    };
  }

  async deleteFile(
    id: string,
    userId?: string,
    permissions?: string[],
    metadata?: { ipAddress?: string; userAgent?: string },
    role?: string,
    siteContext?: FileSiteContext,
  ): Promise<void> {
    const file = await this.repository.findById(id);
    if (!file) {
      throw new AppError("Tệp không tồn tại", 404, ERROR_CODE.FILE_NOT_FOUND);
    }

    const userPermissions = await this.resolveEffectivePermissions(
      userId,
      permissions,
      role,
    );
    const canManageInScope = this.hasScopedFileManage(
      file.siteId,
      role,
      userPermissions,
      siteContext,
    );
    const canDeleteCameraVideoInScope =
      file.folder === MEDIA_FOLDER.CAMERA_VIDEOS &&
      userPermissions.includes(PERMISSIONS.PPE_CAMERA_MANAGE) &&
      Boolean(
        file.siteId &&
          this.getAllowedSiteIds(siteContext).includes(file.siteId),
      );
    // SEC-20: Do not treat null actor and null uploader as matching. Explicitly require both IDs to match.
    const isOwner = Boolean(userId && file.userId && file.userId === userId);
    const hasDeletePermission = userPermissions.includes(
      PERMISSIONS.FILE_DELETE,
    );

    if (
      !canManageInScope &&
      !canDeleteCameraVideoInScope &&
      (!isOwner || !hasDeletePermission)
    ) {
      throw new AppError(
        "Bạn không có quyền xóa tệp này",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    // SEC-18: Bảo lưu binary trên R2 trong suốt thời hạn 30 ngày (soft-delete retention).
    // Tuyệt đối không xóa physical storage object tại đây; việc xóa vĩnh viễn trên R2
    // sẽ do cleanupOrphanFiles thực thi sau khi đã hết hạn lưu trữ 30 ngày.
    const runDelete = async (repo: FileRepository, tx?: any) => {
      await repo.delete(id);

      await repo.createAuditLog({
        actorId: userId,
        action: AUDIT_ACTION.DELETE_FILE,
        targetType: AUDIT_TARGET_TYPE.FILE,
        targetId: id,
        details: { bucketKey: file.bucketKey, fileName: file.fileName },
        ipAddress: metadata?.ipAddress,
        userAgent: metadata?.userAgent,
      });

      // Event-Driven Backbone: Publish file.deleted event (SEC-40)
      if (typeof this.eventBus?.publish === "function") {
        await this.eventBus
          .publish(
            EVENT_NAMES.FILE_DELETED,
            {
              fileId: file.id,
              bucketKey: file.bucketKey,
              deletedAt: new Date().toISOString(),
              actorId: userId || null,
            },
            tx ? { tx } : undefined,
          )
          .catch((err) => {
            if (tx) throw err;
            console.warn(
              "[FileService] Failed to publish file.deleted event:",
              err?.message || err,
            );
          });
      }
    };

    if (typeof (this.repository as any).runInTransaction === "function") {
      await (this.repository as any).runInTransaction(runDelete);
    } else {
      await runDelete(this.repository);
    }
  }

  /**
   * Tải ảnh lên và tối ưu hóa nén / chuyển định dạng tự động bằng Sharp
   */
  async uploadAndProcessImage(
    file: {
      buffer: Buffer;
      originalname: string;
      mimetype: string;
      size: number;
    },
    options: DirectImageUploadDto = {},
    userId?: string,
    permissions?: string[],
    context?: { ipAddress?: string; userAgent?: string },
    role?: string,
    siteContext?: FileSiteContext,
  ): Promise<FileResponseDto> {
    const effectivePerms = await this.resolveEffectivePermissions(
      userId,
      permissions,
      role,
    );
    const canUpload =
      role === ROLES.ADMIN ||
      role === "ADMIN" ||
      effectivePerms.includes(PERMISSIONS.FILE_UPLOAD) ||
      effectivePerms.includes(PERMISSIONS.FILE_MANAGE);

    if (!canUpload) {
      throw new AppError(
        "Bạn không có quyền tải lên tệp tin",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    this.assertRequestedSiteAllowed(options.siteId, role, siteContext);
    const resolvedSiteId =
      options.siteId ??
      siteContext?.siteId ??
      (siteContext?.siteIds?.length === 1 ? siteContext.siteIds[0] : null) ??
      null;

    const folder = (options.folder || MEDIA_FOLDER.IMAGES).trim();
    if (folder.toLowerCase() === MEDIA_FOLDER.CAMERA_VIDEOS) {
      throw new AppError(
        "Thư mục 'camera-videos' chỉ dành cho tệp video (.mp4) tải lên qua Presigned Upload URL",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    if (!file || !file.buffer || file.buffer.length === 0) {
      throw new AppError(
        "Vui lòng cung cấp tệp ảnh hợp lệ",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    // Xử lý nén & tối ưu ảnh qua Sharp
    const processed = await this.imageProcessor.processImage(file.buffer, {
      width: options.width,
      height: options.height,
      fit: options.fit,
      format: options.format || IMAGE_FORMAT.WEBP,
      quality: options.quality || MEDIA_LIMITS.DEFAULT_QUALITY,
    });

    const ext = `.${processed.info.format}`;
    const cleanBasename = path
      .basename(file.originalname, path.extname(file.originalname))
      .toLowerCase()
      .replace(/[^a-z0-9_-]/g, "-")
      .slice(0, 50);
    const finalFileName = `${cleanBasename || "image"}_${uuidv7()}${ext}`;
    const bucketKey = `${folder}/${userId || "public"}/${finalFileName}`;

    // Upload buffer đã nén lên R2
    await this.r2Service.uploadBuffer(
      bucketKey,
      processed.buffer,
      processed.info.mimeType,
    );

    const compressionRatio =
      file.size > 0
        ? `${Math.max(0, Math.round((1 - processed.info.size / file.size) * 100))}%`
        : "0%";

    const persistDirectRecord = async (repo: FileRepository, tx?: any) => {
      const created = await repo.createDirectFile({
        userId: userId || null,
        siteId: resolvedSiteId,
        originalName: file.originalname,
        fileName: finalFileName,
        mimeType: processed.info.mimeType,
        size: processed.info.size,
        bucketKey,
        folder,
        // SEC-22: Secure defaults: Default isPublic to false instead of true
        isPublic: options.isPublic ?? false,
        metadata: {
          width: processed.info.width,
          height: processed.info.height,
          format: processed.info.format,
          originalSize: file.size,
          compressedSize: processed.info.size,
          compressionRatio,
        },
      });

      await repo.createAuditLog({
        actorId: userId,
        action: AUDIT_ACTION.UPLOAD_FILE,
        targetType: AUDIT_TARGET_TYPE.FILE,
        targetId: created.id,
        details: {
          bucketKey,
          originalSize: file.size,
          compressedSize: processed.info.size,
          compressionRatio,
          format: processed.info.format,
        },
        ipAddress: context?.ipAddress,
        userAgent: context?.userAgent,
      });

      // Event-Driven Backbone: Publish file.created event (SEC-39)
      if (typeof this.eventBus?.publish === "function") {
        await this.eventBus
          .publish(
            EVENT_NAMES.FILE_CREATED,
            {
              fileId: created.id,
              bucketKey: created.bucketKey,
              fileName: created.fileName,
              mimeType: created.mimeType,
              size: created.size,
              userId: created.userId,
              folder: created.folder,
              isPublic: created.isPublic,
              metadata: (created.metadata as any) ?? {},
            },
            tx ? { tx } : undefined,
          )
          .catch((err) => {
            if (tx) throw err;
            console.warn(
              "[FileService] Failed to publish file.created event:",
              err?.message || err,
            );
          });
      }

      return created;
    };

    let record;
    try {
      record =
        typeof (this.repository as any).runInTransaction === "function"
          ? await (this.repository as any).runInTransaction(persistDirectRecord)
          : await persistDirectRecord(this.repository);
    } catch (dbErr) {
      await this.r2Service.deleteFiles([bucketKey]).catch(() => {});
      throw dbErr;
    }

    return {
      ...record,
      url: record.isPublic
        ? this.r2Service.getPublicUrl(record.bucketKey)
        : undefined,
    };
  }

  /**
   * Biến đổi ảnh hiện có trong hệ thống qua Sharp (resize, crop, convert format)
   */
  async transformExistingImage(
    id: string,
    options: ImageTransformDto = {},
    userId?: string,
    permissions?: string[],
    role?: string,
    metadata?: { ipAddress?: string; userAgent?: string },
    siteContext?: FileSiteContext,
  ): Promise<
    | {
        buffer: Buffer;
        info: {
          format: string;
          width: number;
          height: number;
          size: number;
          mimeType: string;
        };
        isPublic?: boolean;
      }
    | FileResponseDto
  > {
    if (!options.saveAsNew) {
      this.assertReadPermission(userId, permissions, role);
    }

    const file = await this.repository.findById(id);
    if (!file) {
      throw new AppError("Không tìm thấy tệp tin", 404, ERROR_CODE.NOT_FOUND);
    }

    // SEC-60: Chặn truy cập và biến đổi các tệp chưa hoàn tất upload hoặc chưa được xác nhận
    if (!file.isConfirmed) {
      throw new AppError(
        "Tệp tin chưa hoàn tất tải lên hoặc chưa được xác nhận",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    const effectivePerms = await this.resolveEffectivePermissions(
      userId,
      permissions,
      role,
    );
    const canManageInScope = this.hasScopedFileManage(
      file.siteId,
      role,
      effectivePerms,
      siteContext,
    );
    const isOwner = Boolean(file.userId && userId && file.userId === userId);

    if (!file.isPublic && !isOwner && !canManageInScope) {
      if (!userId) {
        throw new AppError(
          "Vui lòng đăng nhập để truy cập tệp tin",
          401,
          ERROR_CODE.UNAUTHORIZED,
        );
      }
      throw new AppError(
        "Bạn không có quyền truy cập tệp tin này",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    // 1. Fast-fail nếu tệp không phải hình ảnh được hỗ trợ
    if (!this.imageProcessor.isSupportedImageMime(file.mimeType)) {
      throw new AppError(
        "Tệp tin không phải là hình ảnh được hỗ trợ chuyển đổi hoặc biến đổi",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    // 2. Tải buffer ảnh gốc từ R2 an toàn (SEC-38)
    let originalBuffer: Buffer;
    try {
      originalBuffer = await this.r2Service.getObjectBuffer(file.bucketKey);
    } catch (err: any) {
      if (err instanceof AppError) {
        throw err;
      }
      throw new AppError(
        "Không tìm thấy dữ liệu tệp tin trên hệ thống lưu trữ",
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }

    // 3. Biến đổi ảnh qua Sharp
    const processed = await this.imageProcessor.processImage(originalBuffer, {
      width: options.width,
      height: options.height,
      fit: options.fit,
      format: options.format,
      quality: options.quality,
    });

    // 4. Nếu người dùng yêu cầu lưu thành tệp mới (Bắt buộc xác thực và có quyền upload)
    if (options.saveAsNew) {
      if (!userId) {
        throw new AppError(
          "Vui lòng đăng nhập để lưu biến thể tệp tin mới",
          401,
          ERROR_CODE.UNAUTHORIZED,
        );
      }

      const canUpload =
        canManageInScope ||
        role === ROLES.ADMIN ||
        role === "ADMIN" ||
        effectivePerms.includes(PERMISSIONS.FILE_UPLOAD);
      if (!canUpload) {
        throw new AppError(
          "Bạn không có quyền lưu tệp tin mới",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }

      const ext = `.${processed.info.format}`;
      const newFileName = `transformed_${uuidv7()}${ext}`;
      const newBucketKey = `${file.folder}/${userId}/${newFileName}`;

      await this.r2Service.uploadBuffer(
        newBucketKey,
        processed.buffer,
        processed.info.mimeType,
      );

      const persistTransformed = async (repo: FileRepository, tx?: any) => {
        const created = await repo.createDirectFile({
          userId,
          siteId: file.siteId ?? null,
          originalName: `transformed_${file.originalName}`,
          fileName: newFileName,
          mimeType: processed.info.mimeType,
          size: processed.info.size,
          bucketKey: newBucketKey,
          folder: file.folder,
          isPublic: file.isPublic,
          metadata: {
            sourceFileId: file.id,
            width: processed.info.width,
            height: processed.info.height,
            format: processed.info.format,
          },
        });

        if (typeof repo?.createAuditLog === "function") {
          await repo
            .createAuditLog({
              actorId: userId,
              action: AUDIT_ACTION.UPLOAD_FILE,
              targetType: AUDIT_TARGET_TYPE.FILE,
              targetId: created.id,
              details: {
                bucketKey: newBucketKey,
                sourceFileId: file.id,
                size: processed.info.size,
                format: processed.info.format,
                transformed: true,
              },
            })
            .catch(() => {});
        }

        // SEC-59: Event-Driven Backbone - Publish file.created event and record transactional outbox
        if (typeof this.eventBus?.publish === "function") {
          await this.eventBus
            .publish(
              EVENT_NAMES.FILE_CREATED,
              {
                fileId: created.id,
                bucketKey: created.bucketKey,
                fileName: created.fileName,
                mimeType: created.mimeType,
                size: created.size,
                userId: created.userId,
                folder: created.folder,
                isPublic: created.isPublic,
                metadata: (created.metadata as any) ?? {},
              },
              tx ? { tx } : undefined,
            )
            .catch((err) => {
              if (tx) throw err;
              console.warn(
                "[FileService] Failed to publish file.created event on transformed image:",
                err?.message || err,
              );
            });
        }

        return created;
      };

      let record;
      try {
        record =
          typeof (this.repository as any).runInTransaction === "function"
            ? await (this.repository as any).runInTransaction(persistTransformed)
            : await persistTransformed(this.repository);
      } catch (dbErr) {
        await this.r2Service.deleteFiles([newBucketKey]).catch(() => {});
        throw dbErr;
      }

      return {
        ...record,
        url: record.isPublic
          ? this.r2Service.getPublicUrl(record.bucketKey)
          : undefined,
      };
    }

    // SEC-32: Audit logging for on-the-fly image transformations
    if (typeof this.repository?.createAuditLog === "function") {
      await this.repository.createAuditLog({
        actorId: userId,
        action: AUDIT_ACTION.TRANSFORM_IMAGE,
        targetType: AUDIT_TARGET_TYPE.FILE,
        targetId: file.id,
        details: {
          bucketKey: file.bucketKey,
          width: options.width,
          height: options.height,
          fit: options.fit,
          format: options.format,
          quality: options.quality,
        },
        ipAddress: metadata?.ipAddress,
        userAgent: metadata?.userAgent,
      });
    }

    return {
      ...processed,
      isPublic: file.isPublic,
    };
  }

  /**
   * Quét và dọn dẹp các tệp mồ côi (unconfirmed quá hạn và soft-deleted quá hạn retention)
   */
  async cleanupOrphanFiles(
    unconfirmedMaxAgeHours = MEDIA_LIMITS.UNCONFIRMED_CLEANUP_HOURS,
    softDeletedRetentionDays = MEDIA_LIMITS.SOFT_DELETED_RETENTION_DAYS,
    actorContext?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ): Promise<CleanupResultDto> {
    // SEC-29: Chặn tiêu hủy bằng chứng kiểm toán bằng cách bắt buộc softDeletedRetentionDays tối thiểu 30 ngày
    if (softDeletedRetentionDays < MEDIA_LIMITS.SOFT_DELETED_RETENTION_DAYS) {
      throw new AppError(
        `Thời gian lưu giữ tệp đã xóa mềm tối thiểu là ${MEDIA_LIMITS.SOFT_DELETED_RETENTION_DAYS} ngày để bảo vệ bằng chứng kiểm toán`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const unconfirmedCutoff = new Date(
      Date.now() - unconfirmedMaxAgeHours * 60 * 60 * 1000,
    );
    const softDeletedCutoff = new Date(
      Date.now() - softDeletedRetentionDays * 24 * 60 * 60 * 1000,
    );

    // 1. Dọn dẹp unconfirmed files: Phối hợp 2 pha (2-phase cleanup) chống mồ côi (SEC-41)
    const unconfirmed =
      await this.repository.findUnconfirmedOlderThan(unconfirmedCutoff);
    let unconfirmedCleaned = 0;
    if (unconfirmed.length > 0) {
      const keys = unconfirmed.map((f) => f.bucketKey);
      const ids = unconfirmed.map((f) => f.id);

      // Phase 1: Đánh dấu CLEANUP_PENDING (cô lập trạng thái trong CSDL trước khi xóa storage)
      await this.repository.markCleanupPending(ids);

      // Phase 2: Xóa blobs vật lý khỏi R2
      let r2Success = true;
      try {
        await this.r2Service.deleteFiles(keys);
      } catch (err: any) {
        r2Success = false;
        console.warn(
          "[FileService] Failed to delete unconfirmed files from R2:",
          err?.message || err,
        );
      }

      // Phase 3: Hoàn tất hard delete bản ghi trong CSDL sau khi R2 xóa thành công
      if (r2Success) {
        const res = await this.repository.hardDeleteMany(ids);
        unconfirmedCleaned = res.count;
      }
    }

    // 2. Dọn dẹp soft-deleted files past retention
    const softDeleted =
      await this.repository.findSoftDeletedOlderThan(softDeletedCutoff);
    let softDeletedCleaned = 0;
    if (softDeleted.length > 0) {
      const keys = softDeleted.map((f) => f.bucketKey);
      const ids = softDeleted.map((f) => f.id);
      let r2Success = true;
      try {
        await this.r2Service.deleteFiles(keys);
      } catch (err: any) {
        r2Success = false;
        console.warn(
          "[FileService] Failed to delete soft-deleted files from R2:",
          err?.message || err,
        );
      }
      if (r2Success) {
        const res = await this.repository.hardDeleteMany(ids);
        softDeletedCleaned = res.count;
      }
    }

    await this.repository.createAuditLog({
      actorId: actorContext?.actorId,
      action: AUDIT_ACTION.CLEANUP_ORPHAN_FILES,
      targetType: AUDIT_TARGET_TYPE.SYSTEM_CONFIG,
      targetId: SYSTEM_TARGET_ID,
      details: {
        unconfirmedCleaned,
        softDeletedCleaned,
        unconfirmedMaxAgeHours,
        softDeletedRetentionDays,
      },
      ipAddress: actorContext?.ipAddress,
      userAgent: actorContext?.userAgent,
    });

    return {
      unconfirmedCleaned,
      softDeletedCleaned,
      cleanedAt: new Date().toISOString(),
    };
  }
}

export const fileService = new FileService();

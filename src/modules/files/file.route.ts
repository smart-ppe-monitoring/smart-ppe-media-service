import { Router } from "express";
import { FileController } from "./file.controller";
import { verifyJwtLocally } from "../../middlewares/verify-jwt-locally.middleware";
import { maintenanceGuard } from "../../middlewares/maintenance.middleware";
import {
  requirePermission,
  requireAnyPermission,
  requireRole,
} from "../../middlewares/permission.middleware";
import { validate } from "../../middlewares/validate.middleware";
import { requireInternalServiceToken } from "../../middlewares/internal-auth.middleware";
import { uploadImageMiddleware } from "../../middlewares/upload.middleware";
import { sharpRateLimitMiddleware } from "../../middlewares/rate-limit.middleware";
import { PERMISSIONS } from "../../common/constants/permission.constant";
import { ROLES } from "../../common/constants/role.constant";
import {
  fileIdParamSchema,
  requestUploadUrlSchema,
  confirmUploadSchema,
  listFilesSchema,
  internalCameraVideoPresignQuerySchema,
  imageTransformSchema,
  imageTransformQuerySchema,
  imageTransformBodySchema,
  directImageUploadSchema,
  cleanupFilesSchema,
} from "./file.validation";

const controller = new FileController();

export const fileInternalRouter = Router();

fileInternalRouter.post(
  "/cleanup",
  requireInternalServiceToken,
  validate(cleanupFilesSchema, "body"),
  controller.cleanupOrphanFiles,
);

fileInternalRouter.get(
  "/camera-videos/:id/presign",
  requireInternalServiceToken,
  validate(fileIdParamSchema, "params"),
  validate(internalCameraVideoPresignQuerySchema, "query"),
  controller.getInternalCameraVideoPresign,
);

const router = Router();

// 1. Xin presigned upload URL (yêu cầu đăng nhập và có quyền FILE_UPLOAD, FILE_MANAGE hoặc PPE_CAMERA_MANAGE cho folder camera-videos)
router.post(
  "/upload-url",
  verifyJwtLocally,
  maintenanceGuard(),
  requireAnyPermission(
    PERMISSIONS.FILE_UPLOAD,
    PERMISSIONS.FILE_MANAGE,
    PERMISSIONS.PPE_CAMERA_MANAGE,
  ),
  validate(requestUploadUrlSchema),
  controller.requestUploadUrl,
);

// 2. Tải lên và tối ưu hóa ảnh trực tiếp bằng Sharp (WebP, avatar, resize - SEC-35: sharpRateLimitMiddleware)
router.post(
  "/upload-image",
  sharpRateLimitMiddleware,
  verifyJwtLocally,
  maintenanceGuard(),
  requireAnyPermission(PERMISSIONS.FILE_UPLOAD, PERMISSIONS.FILE_MANAGE),
  uploadImageMiddleware.single("image"),
  validate(directImageUploadSchema, "body"),
  controller.uploadImage,
);

// 3. Quét dọn tệp tin rác / mồ côi (chỉ Quản trị viên toàn hệ thống có role ADMIN và quyền FILE_MANAGE)
router.post(
  "/cleanup",
  verifyJwtLocally,
  maintenanceGuard(),
  requireRole(ROLES.ADMIN),
  requirePermission(PERMISSIONS.FILE_MANAGE),
  validate(cleanupFilesSchema, "body"),
  controller.cleanupOrphanFiles,
);

// 3.5. Internal M2M: Cho phép Cron Service kích hoạt dọn dẹp tệp rác định kỳ
router.post(
  "/internal/cleanup",
  requireInternalServiceToken,
  validate(cleanupFilesSchema, "body"),
  controller.cleanupOrphanFiles,
);

// 4. Xác nhận đã upload file lên S3/R2 thành công (yêu cầu quyền FILE_UPLOAD, FILE_MANAGE hoặc PPE_CAMERA_MANAGE cho folder camera-videos - SEC-28)
router.post(
  "/:id/confirm",
  verifyJwtLocally,
  maintenanceGuard(),
  requireAnyPermission(
    PERMISSIONS.FILE_UPLOAD,
    PERMISSIONS.FILE_MANAGE,
    PERMISSIONS.PPE_CAMERA_MANAGE,
  ),
  validate(fileIdParamSchema, "params"),
  validate(confirmUploadSchema),
  controller.confirmUpload,
);

// 4.5. Internal M2M: Cấp presigned URL nội bộ ngắn hạn cho video camera private
router.get(
  "/internal/camera-videos/:id/presign",
  requireInternalServiceToken,
  validate(fileIdParamSchema, "params"),
  validate(internalCameraVideoPresignQuerySchema, "query"),
  controller.getInternalCameraVideoPresign,
);

// 5. Danh sách tệp tin (yêu cầu đăng nhập và có quyền FILE_READ, FILE_MANAGE hoặc PPE_CAMERA_MANAGE cho folder camera-videos)
router.get(
  "/",
  verifyJwtLocally,
  maintenanceGuard(),
  requireAnyPermission(
    PERMISSIONS.FILE_READ,
    PERMISSIONS.FILE_MANAGE,
    PERMISSIONS.PPE_CAMERA_MANAGE,
  ),
  validate(listFilesSchema, "query"),
  controller.findAll,
);

// 6. Lấy chi tiết thông tin tệp (yêu cầu đăng nhập và có quyền FILE_READ, FILE_MANAGE hoặc PPE_CAMERA_MANAGE cho camera-videos theo site)
router.get(
  "/:id",
  verifyJwtLocally,
  maintenanceGuard(),
  requireAnyPermission(
    PERMISSIONS.FILE_READ,
    PERMISSIONS.FILE_MANAGE,
    PERMISSIONS.PPE_CAMERA_MANAGE,
  ),
  validate(fileIdParamSchema, "params"),
  controller.findById,
);

// 7. Biến đổi ảnh on-the-fly qua Sharp (Read-only GET - RFC 7231 Safe & Idempotent - SEC-35 & MED-P0-01)
router.get(
  "/:id/transform",
  sharpRateLimitMiddleware,
  verifyJwtLocally,
  maintenanceGuard(),
  requireAnyPermission(PERMISSIONS.FILE_READ, PERMISSIONS.FILE_MANAGE),
  validate(fileIdParamSchema, "params"),
  validate(imageTransformQuerySchema, "query"),
  controller.transformImage,
);

// 8. Biến đổi ảnh và lưu thành bản ghi tệp mới (Mutation POST - SEC-23: Yêu cầu JWT & Quyền FILE_UPLOAD - SEC-35: sharpRateLimitMiddleware)
router.post(
  "/:id/transform",
  sharpRateLimitMiddleware,
  verifyJwtLocally,
  maintenanceGuard(),
  requireAnyPermission(PERMISSIONS.FILE_UPLOAD, PERMISSIONS.FILE_MANAGE),
  validate(fileIdParamSchema, "params"),
  validate(imageTransformBodySchema, "body"),
  controller.transformImage,
);

// 9. Xin presigned download URL (yêu cầu đăng nhập và có quyền FILE_READ, FILE_MANAGE, PPE_CAMERA_READ hoặc PPE_CAMERA_MANAGE)
router.get(
  "/:id/download-url",
  verifyJwtLocally,
  maintenanceGuard(),
  requireAnyPermission(
    PERMISSIONS.FILE_READ,
    PERMISSIONS.FILE_MANAGE,
    PERMISSIONS.PPE_CAMERA_READ,
    PERMISSIONS.PPE_CAMERA_MANAGE,
  ),
  validate(fileIdParamSchema, "params"),
  controller.getDownloadUrl,
);

// 10. Direct download (302 redirect trực tiếp tới signed URL - MED-P0-01)
router.get(
  "/:id/download",
  verifyJwtLocally,
  maintenanceGuard(),
  requireAnyPermission(
    PERMISSIONS.FILE_READ,
    PERMISSIONS.FILE_MANAGE,
    PERMISSIONS.PPE_CAMERA_READ,
    PERMISSIONS.PPE_CAMERA_MANAGE,
  ),
  validate(fileIdParamSchema, "params"),
  controller.downloadDirect,
);

// 11. Xóa tệp (yêu cầu đăng nhập và có quyền FILE_DELETE, FILE_MANAGE hoặc PPE_CAMERA_MANAGE cho camera-videos theo site)
router.delete(
  "/:id",
  verifyJwtLocally,
  maintenanceGuard(),
  requireAnyPermission(
    PERMISSIONS.FILE_DELETE,
    PERMISSIONS.FILE_MANAGE,
    PERMISSIONS.PPE_CAMERA_MANAGE,
  ),
  validate(fileIdParamSchema, "params"),
  controller.delete,
);

export default router;

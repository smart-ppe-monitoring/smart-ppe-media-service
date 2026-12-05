import {
  openapiRegistry,
  PaginationMetaSchema,
} from "../../config/openapi/openapi.registry";
import {
  requestUploadUrlSchema,
  confirmUploadSchema,
  fileIdParamSchema,
  listFilesSchema,
  imageTransformQuerySchema,
  imageTransformBodySchema,
  directImageUploadSchema,
  cleanupFilesSchema,
} from "./file.validation";
import { z } from "zod";

export function registerFileOpenApi(): void {
  // Register Schemas
  openapiRegistry.register("RequestUploadUrlRequest", requestUploadUrlSchema);
  openapiRegistry.register("ConfirmUploadRequest", confirmUploadSchema);

  const FileItemSchema = z.object({
    id: z
      .string()
      .uuid()
      .openapi({ example: "01923456-789a-7bc0-8123-456789abcdef" }),
    userId: z
      .string()
      .uuid()
      .nullable()
      .openapi({ example: "01923456-789a-7bc0-8123-456789abcdef" }),
    siteId: z
      .string()
      .uuid()
      .nullable()
      .optional()
      .openapi({ example: "01923456-789a-7bc0-8123-456789abcde0" }),
    originalName: z.string().openapi({ example: "invoice-2026.pdf" }),
    fileName: z.string().openapi({ example: "invoice-2026_01923456.pdf" }),
    mimeType: z.string().openapi({ example: "application/pdf" }),
    size: z.number().int().openapi({ example: 1048576 }),
    bucketKey: z
      .string()
      .openapi({ example: "camera-videos/site-id/uuid_demo.mp4" }),
    folder: z.string().openapi({
      example: "camera-videos",
      description:
        "Thư mục phân loại: 'general', 'images', 'avatars', 'thumbnails', hoặc 'camera-videos' (chỉ prefix 'camera-videos/' được phép đọc công khai ẩn danh để làm Camera streamUrl; các thư mục/chứng cứ khác luôn private).",
    }),
    isPublic: z.boolean().openapi({ example: false }),
    isConfirmed: z.boolean().openapi({ example: true }),
    url: z
      .string()
      .optional()
      .openapi({
        example:
          "https://smart-ppe-api.example.com/ppe-evidences/camera-videos/site-id/uuid_demo.mp4",
        description:
          "URL HTTPS công khai trả về sau confirm khi isPublic=true. Lưu ý: trên MinIO bucket 'ppe-evidences', chỉ duy nhất prefix 'camera-videos/' cho phép HTTP GET không kèm chữ ký để làm streamUrl cho camera & AI Service (smart-ppe-infra#6); mọi tiền tố khác vẫn trả 403 nếu truy cập ẩn danh.",
      }),
    metadata: z.record(z.unknown()).optional().nullable(),
    createdAt: z.string().datetime(),
    updatedAt: z.string().datetime(),
    user: z
      .object({
        id: z.string().uuid(),
        fullName: z.string().nullable(),
      })
      .optional()
      .nullable(),
  });

  openapiRegistry.register("FileItem", FileItemSchema);

  // 1. POST /files/upload-url
  openapiRegistry.registerPath({
    method: "post",
    path: "/files/upload-url",
    tags: ["Files & Media Storage"],
    summary:
      "Xin Presigned Upload URL để tải tệp trực tiếp lên S3/R2 (Yêu cầu đăng nhập)",
    description:
      "Hỗ trợ tối đa 100MB qua Presigned PUT URL. Riêng khi truyền folder='camera-videos': yêu cầu quyền PPE_CAMERA_MANAGE, FILE_MANAGE hoặc role ADMIN; chỉ chấp nhận định dạng video/mp4 (.mp4), bắt buộc gắn công trường hợp lệ, tự động ép isPublic=true và sinh bucketKey dạng 'camera-videos/<siteId>/<uuidv7>_<name>.mp4' để dùng làm streamUrl công khai cho Camera/AI Service.",
    security: [{ BearerAuth: [] }],
    request: {
      body: {
        content: {
          "application/json": {
            schema: requestUploadUrlSchema,
          },
        },
      },
    },
    responses: {
      201: {
        description: "Tạo presigned upload URL thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              message: z
                .string()
                .openapi({ example: "Tạo link tải lên thành công" }),
              data: z.object({
                fileId: z.string().uuid(),
                uploadUrl: z.string().url(),
                bucketKey: z.string(),
                isPublic: z.boolean(),
                expiresIn: z.number(),
              }),
            }),
          },
        },
      },
      400: {
        description:
          "Dữ liệu không hợp lệ hoặc định dạng/dung lượng tệp bị từ chối (camera-videos chỉ nhận .mp4 <= 100MB)",
      },
      401: { description: "Chưa xác thực" },
      403: {
        description:
          "Không đủ quyền (folder='camera-videos' đòi hỏi PPE_CAMERA_MANAGE/FILE_MANAGE/ADMIN) hoặc sai phạm vi siteId",
      },
    },
  });

  // 2. POST /files/{id}/confirm
  openapiRegistry.registerPath({
    method: "post",
    path: "/files/{id}/confirm",
    tags: ["Files & Media Storage"],
    summary: "Xác nhận đã tải tệp lên S3/R2 thành công",
    description:
      "Xác thực tệp đã tồn tại trên MinIO/S3, kiểm tra kích thước thực tế (<= 100MB), Content-Type và magic bytes (kể cả ftyp đối với video/mp4). Khi isPublic=true (như folder 'camera-videos'), trả về trường data.url HTTPS công khai sẵn sàng gán vào Camera.streamUrl (chỉ prefix camera-videos/ cho phép GET ẩn danh).",
    security: [{ BearerAuth: [] }],
    request: {
      params: fileIdParamSchema,
      body: {
        content: {
          "application/json": {
            schema: confirmUploadSchema,
          },
        },
      },
    },
    responses: {
      200: {
        description: "Xác nhận tải tệp thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              message: z.string(),
              data: FileItemSchema,
            }),
          },
        },
      },
      400: { description: "Tệp đã được xác nhận trước đó" },
      403: { description: "Không có quyền xác nhận tệp của người khác" },
      404: { description: "Không tìm thấy tệp" },
    },
  });

  // 3. GET /files
  openapiRegistry.registerPath({
    method: "get",
    path: "/files",
    tags: ["Files & Media Storage"],
    summary:
      "Danh sách tệp tin (hỗ trợ lọc theo thư mục, public/private, tìm kiếm)",
    security: [{ BearerAuth: [] }],
    request: {
      query: listFilesSchema,
    },
    responses: {
      200: {
        description: "Lấy danh sách tệp thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              data: z.array(FileItemSchema),
              meta: PaginationMetaSchema,
            }),
          },
        },
      },
    },
  });

  // 4. GET /files/{id}
  openapiRegistry.registerPath({
    method: "get",
    path: "/files/{id}",
    tags: ["Files & Media Storage"],
    summary: "Chi tiết thông tin tệp tin",
    security: [{ BearerAuth: [] }],
    request: {
      params: fileIdParamSchema,
    },
    responses: {
      200: {
        description: "Lấy thông tin tệp thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              data: FileItemSchema,
            }),
          },
        },
      },
      403: { description: "Không có quyền xem tệp riêng tư này" },
      404: { description: "Không tìm thấy tệp" },
    },
  });

  // 5. GET /files/{id}/download-url
  openapiRegistry.registerPath({
    method: "get",
    path: "/files/{id}/download-url",
    tags: ["Files & Media Storage"],
    summary:
      "Lấy Presigned Download URL có chữ ký và thời hạn để tải tệp riêng tư",
    security: [{ BearerAuth: [] }],
    request: {
      params: fileIdParamSchema,
    },
    responses: {
      200: {
        description: "Lấy download URL thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              data: z.object({
                downloadUrl: z.string().url(),
                expiresIn: z.number(),
                fileName: z.string(),
              }),
            }),
          },
        },
      },
      400: { description: "Tệp chưa hoàn tất tải lên hoặc chưa được xác nhận" },
      403: { description: "Không có quyền truy cập tệp" },
      404: { description: "Không tìm thấy tệp" },
    },
  });

  // 6. GET /files/{id}/download
  openapiRegistry.registerPath({
    method: "get",
    path: "/files/{id}/download",
    tags: ["Files & Media Storage"],
    summary: "Chuyển hướng (302 Redirect) trực tiếp đến download URL của tệp",
    security: [{ BearerAuth: [] }],
    request: {
      params: fileIdParamSchema,
    },
    responses: {
      302: { description: "Chuyển hướng trực tiếp tới URL tệp tin" },
      400: { description: "Tệp chưa hoàn tất tải lên hoặc chưa được xác nhận" },
      403: { description: "Không có quyền truy cập tệp" },
      404: { description: "Không tìm thấy tệp" },
    },
  });

  // 7. DELETE /files/{id}
  openapiRegistry.registerPath({
    method: "delete",
    path: "/files/{id}",
    tags: ["Files & Media Storage"],
    summary: "Xóa tệp tin khỏi cơ sở dữ liệu và lưu trữ S3/R2",
    security: [{ BearerAuth: [] }],
    request: {
      params: fileIdParamSchema,
    },
    responses: {
      200: {
        description: "Xóa tệp thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              message: z.string(),
            }),
          },
        },
      },
      403: { description: "Không có quyền xóa tệp của người khác" },
      404: { description: "Không tìm thấy tệp" },
    },
  });

  // 8. POST /files/upload-image (Direct Multipart Upload)
  openapiRegistry.registerPath({
    method: "post",
    path: "/files/upload-image",
    tags: ["Files & Media Storage"],
    summary: "Tải lên và tối ưu hóa hình ảnh trực tiếp qua Sharp (Multipart/form-data)",
    security: [{ BearerAuth: [] }],
    request: {
      body: {
        content: {
          "multipart/form-data": {
            schema: z.object({
              image: z.string().openapi({ format: "binary", description: "File ảnh cần tải lên" }),
              folder: z.string().optional().openapi({ example: "images" }),
              isPublic: z.boolean().optional().openapi({ example: true }),
            }),
          },
        },
      },
    },
    responses: {
      201: {
        description: "Tải lên và tối ưu ảnh thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              message: z.string(),
              data: FileItemSchema,
            }),
          },
        },
      },
      400: { description: "File không hợp lệ hoặc vượt quá kích thước" },
      401: { description: "Chưa xác thực" },
    },
  });

  // 9. POST /files/cleanup
  openapiRegistry.registerPath({
    method: "post",
    path: "/files/cleanup",
    tags: ["Files & Media Storage"],
    summary: "Quét dọn tệp tin rác / mồ côi (Yêu cầu FILE_MANAGE)",
    security: [{ BearerAuth: [] }],
    request: {
      body: {
        content: {
          "application/json": {
            schema: cleanupFilesSchema,
          },
        },
      },
    },
    responses: {
      200: {
        description: "Quét dọn tệp tin rác hoàn tất",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              message: z.string(),
              data: z.object({
                unconfirmedCleaned: z.number(),
                softDeletedCleaned: z.number(),
              }),
            }),
          },
        },
      },
      401: { description: "Chưa xác thực" },
      403: { description: "Không có quyền quản lý tệp tin" },
    },
  });

  // 10. GET /files/{id}/transform
  openapiRegistry.registerPath({
    method: "get",
    path: "/files/{id}/transform",
    tags: ["Files & Media Storage"],
    summary: "Biến đổi hình ảnh on-the-fly qua Sharp (Resize, Quality, Format WebP/JPEG)",
    security: [{ BearerAuth: [] }],
    request: {
      params: fileIdParamSchema,
      query: imageTransformQuerySchema,
    },
    responses: {
      200: {
        description: "Trả về dữ liệu nhị phân của hình ảnh đã biến đổi",
        content: {
          "image/webp": { schema: z.string().openapi({ format: "binary" }) },
          "image/jpeg": { schema: z.string().openapi({ format: "binary" }) },
          "image/png": { schema: z.string().openapi({ format: "binary" }) },
        },
      },
      400: { description: "Tham số biến đổi ảnh không hợp lệ" },
      404: { description: "Không tìm thấy tệp ảnh" },
    },
  });

  // 11. POST /files/{id}/transform
  openapiRegistry.registerPath({
    method: "post",
    path: "/files/{id}/transform",
    tags: ["Files & Media Storage"],
    summary: "Biến đổi hình ảnh và lưu thành bản ghi tệp mới trong hệ thống",
    security: [{ BearerAuth: [] }],
    request: {
      params: fileIdParamSchema,
      body: {
        content: {
          "application/json": {
            schema: imageTransformBodySchema,
          },
        },
      },
    },
    responses: {
      201: {
        description: "Tạo ảnh biến đổi mới thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              message: z.string(),
              data: FileItemSchema,
            }),
          },
        },
      },
      400: { description: "Tham số biến đổi ảnh không hợp lệ" },
      401: { description: "Chưa xác thực" },
      404: { description: "Không tìm thấy tệp ảnh gốc" },
    },
  });
}

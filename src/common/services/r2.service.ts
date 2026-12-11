import {
  S3Client,
  DeleteObjectCommand,
  DeleteObjectsCommand,
  PutObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  HeadBucketCommand,
  ListObjectsV2Command,
  ListObjectsV2CommandOutput,
} from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import { r2Config } from "../../config/r2.config";
import { envConfig } from "../../config/env.config";
import { AppError } from "../errors/app-error";
import { ERROR_CODE } from "../errors/error-code";
import { MEDIA_LIMITS } from "../constants/media.constant";

export interface R2ServiceOptions {
  endpoint?: string;
  publicEndpoint?: string;
  presignClient?: S3Client;
  bucketName?: string;
  region?: string;
  forcePathStyle?: boolean;
  accessKeyId?: string;
  secretAccessKey?: string;
}

export class R2Service {
  private readonly client: S3Client;
  private readonly presignClient: S3Client;
  private readonly bucketName: string;
  private readonly endpoint: string;
  private readonly publicEndpoint: string;

  constructor(options?: R2ServiceOptions) {
    // SEC-21: Support S3_ENDPOINT, PPE_MINIO_ENDPOINT, and local MinIO overrides
    const explicitS3Endpoint =
      options?.endpoint ||
      (process.env.S3_ENDPOINT && process.env.S3_ENDPOINT.trim().length > 0
        ? process.env.S3_ENDPOINT.trim()
        : envConfig.s3?.endpoint && envConfig.s3.endpoint.trim().length > 0 && envConfig.s3.endpoint !== "http://localhost:9000"
          ? envConfig.s3.endpoint.trim()
          : undefined);

    const r2AccountId = (r2Config.accountId || "").trim();

    let endpoint: string;
    let forcePathStyle = false;
    let region = "auto";
    let accessKeyId: string | undefined = options?.accessKeyId;
    let secretAccessKey: string | undefined = options?.secretAccessKey;

    if (explicitS3Endpoint) {
      endpoint = explicitS3Endpoint;
      forcePathStyle = options?.forcePathStyle ?? true;
      region = options?.region || process.env.S3_REGION || envConfig.s3?.region || "us-east-1";
      accessKeyId =
        accessKeyId ||
        process.env.S3_ACCESS_KEY?.trim() ||
        process.env.PPE_MINIO_ROOT_USER?.trim() ||
        envConfig.s3?.accessKeyId ||
        envConfig.minio?.accessKeyId ||
        r2Config.accessKeyId ||
        "minio_admin";
      secretAccessKey =
        secretAccessKey ||
        process.env.S3_SECRET_KEY?.trim() ||
        process.env.PPE_MINIO_ROOT_PASSWORD?.trim() ||
        envConfig.s3?.secretAccessKey ||
        envConfig.minio?.secretAccessKey ||
        r2Config.secretAccessKey ||
        "minio_admin_secret";
    } else if (r2AccountId.length > 0) {
      endpoint = `https://${r2AccountId}.r2.cloudflarestorage.com`;
      forcePathStyle = options?.forcePathStyle ?? false;
      region = options?.region || "auto";
      accessKeyId = accessKeyId || r2Config.accessKeyId;
      secretAccessKey = secretAccessKey || r2Config.secretAccessKey;
    } else {
      endpoint = envConfig.minio?.endpoint || process.env.PPE_MINIO_ENDPOINT || "http://localhost:9000";
      forcePathStyle = options?.forcePathStyle ?? (envConfig.minio?.forcePathStyle ?? true);
      region = options?.region || "us-east-1";
      accessKeyId =
        accessKeyId ||
        process.env.S3_ACCESS_KEY?.trim() ||
        process.env.PPE_MINIO_ROOT_USER?.trim() ||
        envConfig.s3?.accessKeyId ||
        envConfig.minio?.accessKeyId ||
        r2Config.accessKeyId ||
        "minio_admin";
      secretAccessKey =
        secretAccessKey ||
        process.env.S3_SECRET_KEY?.trim() ||
        process.env.PPE_MINIO_ROOT_PASSWORD?.trim() ||
        envConfig.s3?.secretAccessKey ||
        envConfig.minio?.secretAccessKey ||
        r2Config.secretAccessKey ||
        "minio_admin_secret";
    }

    this.endpoint = endpoint;
    const isR2Mode = !explicitS3Endpoint && r2AccountId.length > 0;
    const resolvedPublicEndpoint =
      options?.publicEndpoint !== undefined
        ? options.publicEndpoint.trim()
        : options?.endpoint !== undefined || isR2Mode
          ? ""
          : (
              process.env.S3_PUBLIC_ENDPOINT ||
              process.env.PPE_MINIO_PUBLIC_ENDPOINT ||
              process.env.MINIO_PUBLIC_ENDPOINT ||
              envConfig.s3?.publicEndpoint ||
              envConfig.minio?.publicEndpoint ||
              ""
            ).trim();
    this.publicEndpoint = resolvedPublicEndpoint;
    this.bucketName = isR2Mode
      ? options?.bucketName ||
        r2Config.bucketName ||
        process.env.S3_BUCKET?.trim() ||
        envConfig.s3?.bucket ||
        envConfig.minio?.bucketEvidences ||
        "smart-ppe-evidence"
      : options?.bucketName ||
        process.env.S3_BUCKET?.trim() ||
        process.env.PPE_MINIO_BUCKET_EVIDENCES?.trim() ||
        envConfig.s3?.bucket ||
        envConfig.minio?.bucketEvidences ||
        r2Config.bucketName ||
        "smart-ppe-evidence";

    const isProduction = process.env.NODE_ENV === "production";
    const resolvedAccessKey = (accessKeyId || "").trim();
    const resolvedSecretKey = (secretAccessKey || "").trim();
    const hasCustomExplicitCreds = Boolean(
      options?.accessKeyId && options?.secretAccessKey,
    );
    const defaultMinioAccessKeys = new Set(["minio_admin", "minioadmin"]);
    const defaultMinioSecretKeys = new Set([
      "minio_admin_secret",
      "minioadmin",
    ]);

    if (
      isProduction &&
      (!resolvedAccessKey ||
        !resolvedSecretKey ||
        defaultMinioAccessKeys.has(resolvedAccessKey.toLowerCase()) ||
        defaultMinioSecretKeys.has(resolvedSecretKey.toLowerCase()))
    ) {
      throw new Error(
        "Object Storage credentials (R2/S3/MinIO) cannot use empty or default values in production",
      );
    }

    const credentials = {
      accessKeyId: resolvedAccessKey || "minio_admin",
      secretAccessKey: resolvedSecretKey || "minio_admin_secret",
    };

    this.client = new S3Client({
      region,
      endpoint: this.endpoint,
      forcePathStyle,
      credentials,
    });

    if (options?.presignClient) {
      this.presignClient = options.presignClient;
    } else if (
      this.publicEndpoint &&
      this.publicEndpoint !== this.endpoint
    ) {
      this.presignClient = new S3Client({
        region,
        endpoint: this.publicEndpoint,
        forcePathStyle,
        credentials,
      });
    } else {
      this.presignClient = this.client;
    }
  }

  getEndpoint(): string {
    return this.endpoint;
  }

  getPublicEndpoint(): string {
    return this.publicEndpoint || this.endpoint;
  }

  getBucketName(): string {
    return this.bucketName;
  }

  /**
   * Tạo presigned PUT URL để client upload trực tiếp lên R2.
   * @param key     Đường dẫn file trong bucket (VD: avatars/userId/1234.webp)
   * @param contentType  MIME type của file (VD: image/webp)
   * @returns URL có thể dùng để PUT file trong thời gian `presignedUrlExpiresIn` giây
   */
  async getPresignedUploadUrl(
    key: string,
    contentType: string,
    expiresInSeconds: number = r2Config.presignedUrlExpiresIn,
  ): Promise<string> {
    const command = new PutObjectCommand({
      Bucket: this.bucketName,
      Key: key,
      ContentType: contentType,
    });

    return getSignedUrl(this.presignClient, command, {
      expiresIn: expiresInSeconds,
    });
  }

  /**
   * Tạo presigned GET URL để client tải file private an toàn từ R2.
   * @param key Đường dẫn file trong bucket
   * @param expiresInSeconds Thời gian hết hạn của URL (mặc định 3600 giây = 1 giờ)
   * @param originalFilename Tên file gốc (nếu truyền, sẽ thiết lập header Content-Disposition)
   */
  async getPresignedDownloadUrl(
    key: string,
    expiresInSeconds: number = 3600,
    originalFilename?: string,
  ): Promise<string> {
    let responseContentDisposition: string | undefined = undefined;
    if (originalFilename) {
      const asciiFallback = originalFilename
        .replace(/[^\x20-\x7E]/g, "_")
        .replace(/["\\]/g, "");
      const utf8Encoded = encodeURIComponent(originalFilename);
      responseContentDisposition = `attachment; filename="${asciiFallback}"; filename*=UTF-8''${utf8Encoded}`;
    }

    const command = new GetObjectCommand({
      Bucket: this.bucketName,
      Key: key,
      ResponseContentDisposition: responseContentDisposition,
    });

    return getSignedUrl(this.presignClient, command, {
      expiresIn: expiresInSeconds,
    });
  }

  /**
   * Tạo presigned GET URL sử dụng endpoint nội bộ (vd: http://ppe-minio:9000) để microservice
   * khác như AI Service đọc tệp trực tiếp trong mạng Docker mà không đi vòng qua public host.
   */
  async getInternalPresignedDownloadUrl(
    key: string,
    expiresInSeconds: number = MEDIA_LIMITS.CAMERA_VIDEO_PRESIGN_EXPIRES_IN,
    originalFilename?: string,
  ): Promise<string> {
    let responseContentDisposition: string | undefined = undefined;
    if (originalFilename) {
      const asciiFallback = originalFilename
        .replace(/[^\x20-\x7E]/g, "_")
        .replace(/["\\]/g, "");
      const utf8Encoded = encodeURIComponent(originalFilename);
      responseContentDisposition = `attachment; filename="${asciiFallback}"; filename*=UTF-8''${utf8Encoded}`;
    }

    const command = new GetObjectCommand({
      Bucket: this.bucketName,
      Key: key,
      ResponseContentDisposition: responseContentDisposition,
    });

    return getSignedUrl(this.client, command, {
      expiresIn: expiresInSeconds,
    });
  }

  /**
   * Kiểm tra nhanh kết nối tới Object Storage (R2/MinIO) cho /health.
   */
  async checkStorageHealth(): Promise<boolean> {
    try {
      await this.client.send(
        new HeadBucketCommand({ Bucket: this.bucketName }),
      );
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Lấy URL public truy cập file trên R2 hoặc MinIO/S3.
   * @param key Đường dẫn file trong bucket
   */
  getPublicUrl(key: string): string {
    if (this.publicEndpoint && this.publicEndpoint.trim().length > 0) {
      const base = this.publicEndpoint.replace(/\/$/, "");
      return `${base}/${this.bucketName}/${key}`;
    }
    if (r2Config.publicBaseUrl && r2Config.publicBaseUrl.trim().length > 0) {
      const base = r2Config.publicBaseUrl.replace(/\/$/, "");
      return `${base}/${key}`;
    }
    const base = this.endpoint.replace(/\/$/, "");
    return `${base}/${this.bucketName}/${key}`;
  }

  /**
   * Liệt kê TẤT CẢ các đối tượng trong bucket theo tiền tố (Prefix).
   * Sử dụng vòng lặp ContinuationToken để xử lý bucket lớn hơn 1000 objects.
   */
  async listObjects(
    prefix?: string,
  ): Promise<Array<{ key: string; lastModified?: Date; size?: number }>> {
    try {
      const allObjects: Array<{
        key: string;
        lastModified?: Date;
        size?: number;
      }> = [];
      let continuationToken: string | undefined = undefined;

      do {
        const command: ListObjectsV2Command = new ListObjectsV2Command({
          Bucket: this.bucketName,
          Prefix: prefix,
          ContinuationToken: continuationToken,
        });

        const response: ListObjectsV2CommandOutput =
          await this.client.send(command);
        if (response.Contents) {
          for (const obj of response.Contents) {
            if (obj.Key && obj.Key.length > 0) {
              allObjects.push({
                key: obj.Key,
                lastModified: obj.LastModified,
                size: obj.Size,
              });
            }
          }
        }

        continuationToken = response.IsTruncated
          ? response.NextContinuationToken
          : undefined;
      } while (continuationToken);

      return allObjects;
    } catch (err: any) {
      console.warn(
        "[R2Service] listObjects failed or bucket not accessible:",
        err.message,
      );
      return [];
    }
  }

  /**
   * Xóa file khỏi R2.
   * @param key Đường dẫn file trong bucket
   */
  async deleteFile(key: string): Promise<void> {
    const command = new DeleteObjectCommand({
      Bucket: this.bucketName,
      Key: key,
    });
    await this.client.send(command);
  }

  /**
   * Xóa hàng loạt file khỏi R2 theo batch (tối đa 1000 files/lần gọi theo chuẩn S3).
   * Kiểm tra và bắt buộc xử lý lỗi response.Errors để chống rò rỉ blobs mồ côi (SEC-48).
   * @param keys Danh sách đường dẫn file trong bucket
   */
  async deleteFiles(keys: string[]): Promise<void> {
    if (!keys || keys.length === 0) return;
    const CHUNK_SIZE = 1000;
    for (let i = 0; i < keys.length; i += CHUNK_SIZE) {
      const chunk = keys.slice(i, i + CHUNK_SIZE);
      const command = new DeleteObjectsCommand({
        Bucket: this.bucketName,
        Delete: {
          Objects: chunk.map((key) => ({ Key: key })),
          Quiet: true,
        },
      });
      const response = await this.client.send(command);
      if (response.Errors && response.Errors.length > 0) {
        const errorDetails = response.Errors.map(
          (err) =>
            `${err.Key ?? "unknown"}: ${err.Code ?? "Unknown"} (${err.Message ?? ""})`,
        ).join(", ");
        throw new AppError(
          `S3 batch deletion partial failure (${response.Errors.length} objects failed): ${errorDetails}`,
          500,
          ERROR_CODE.INTERNAL_SERVER_ERROR,
        );
      }
    }
  }

  /**
   * Tải trực tiếp Buffer lên R2/S3 (dùng cho buffer ảnh đã xử lý bởi Sharp).
   * @param key Đường dẫn file trong bucket
   * @param buffer Dữ liệu binary
   * @param contentType MIME type của file
   */
  async uploadBuffer(
    key: string,
    buffer: Buffer,
    contentType: string,
  ): Promise<{ key: string; size: number }> {
    const command = new PutObjectCommand({
      Bucket: this.bucketName,
      Key: key,
      Body: buffer,
      ContentType: contentType,
    });
    await this.client.send(command);
    return { key, size: buffer.length };
  }

  /**
   * Tải Buffer tệp từ R2/S3 về bộ nhớ (dùng để xử lý biến đổi ảnh hoặc kiểm tra).
   * Giới hạn buffer tối đa để ngăn ngừa tấn công DoS làm sập V8 Heap do cạn bộ nhớ (SEC-38).
   * @param key Đường dẫn file trong bucket
   * @param maxBufferBytes Giới hạn dung lượng buffer tối đa cho phép (mặc định 25MB)
   */
  async getObjectBuffer(
    key: string,
    maxBufferBytes: number = MEDIA_LIMITS.MAX_STREAM_BUFFER_BYTES,
  ): Promise<Buffer> {
    const command = new GetObjectCommand({
      Bucket: this.bucketName,
      Key: key,
    });
    const response = await this.client.send(command);
    if (!response.Body) {
      throw new Error(`Object body is empty for key: ${key}`);
    }

    if (
      typeof response.ContentLength === "number" &&
      response.ContentLength > maxBufferBytes
    ) {
      if (typeof (response.Body as any).destroy === "function") {
        (response.Body as any).destroy();
      }
      throw new AppError(
        `Dung lượng đối tượng (${Math.round(response.ContentLength / (1024 * 1024))}MB) vượt quá giới hạn bộ nhớ đệm cho phép (${Math.round(maxBufferBytes / (1024 * 1024))}MB)`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    let totalBytes = 0;
    const chunks: Buffer[] = [];
    for await (const rawChunk of response.Body as any) {
      const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
      totalBytes += chunk.length;
      if (totalBytes > maxBufferBytes) {
        if (typeof (response.Body as any).destroy === "function") {
          (response.Body as any).destroy();
        }
        throw new AppError(
          `Dung lượng luồng tệp tin (${Math.round(totalBytes / (1024 * 1024))}MB) vượt quá giới hạn bộ nhớ đệm cho phép (${Math.round(maxBufferBytes / (1024 * 1024))}MB)`,
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  }

  /**
   * Đọc một phần đầu (Range) của đối tượng trên R2/S3 để kiểm tra magic bytes chống giả mạo MIME (MED-P1-01).
   */
  async getObjectHeadBytes(
    key: string,
    maxBytes: number = 64,
  ): Promise<Buffer> {
    const safeBytes = Math.max(1, Math.min(maxBytes, 4096));
    const command = new GetObjectCommand({
      Bucket: this.bucketName,
      Key: key,
      Range: `bytes=0-${safeBytes - 1}`,
    });
    const response = await this.client.send(command);
    if (!response.Body) {
      return Buffer.alloc(0);
    }

    const chunks: Buffer[] = [];
    let total = 0;
    for await (const rawChunk of response.Body as any) {
      const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
      const remaining = safeBytes - total;
      if (remaining <= 0) break;
      chunks.push(chunk.length > remaining ? chunk.subarray(0, remaining) : chunk);
      total += Math.min(chunk.length, remaining);
      if (total >= safeBytes) {
        if (typeof (response.Body as any).destroy === "function") {
          (response.Body as any).destroy();
        }
        break;
      }
    }
    return Buffer.concat(chunks);
  }

  /**
   * Lấy metadata đối tượng từ R2/S3 để xác thực sự tồn tại, dung lượng thực tế và content-type (SEC-05).
   * @param key Đường dẫn file trong bucket
   */
  async headObject(
    key: string,
  ): Promise<{ size: number; contentType?: string; exists: boolean }> {
    try {
      const command = new HeadObjectCommand({
        Bucket: this.bucketName,
        Key: key,
      });
      const response = await this.client.send(command);
      return {
        size: response.ContentLength ?? 0,
        contentType: response.ContentType,
        exists: true,
      };
    } catch (err: any) {
      if (
        err.name === "NotFound" ||
        err.$metadata?.httpStatusCode === 404 ||
        err.message?.includes("404") ||
        err.Code === "NoSuchKey"
      ) {
        return { size: 0, exists: false };
      }
      throw err;
    }
  }
}

export const r2Service = new R2Service();

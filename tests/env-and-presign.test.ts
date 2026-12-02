import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { envSchema } from "../src/config/env.config";
import { R2Service } from "../src/common/services/r2.service";

describe("GRP-P0-01 & GRP-P0-02: Media production env & MinIO public presignClient", () => {
  it("validates satellite production env without Identity/OAuth/Encryption secrets", () => {
    const parsed = envSchema.safeParse({
      NODE_ENV: "production",
      MEDIA_DATABASE_URL:
        "postgresql://ppe_media_user:pass@ppe-postgres:5432/ppe_media_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
      GATEWAY_INTERNAL_SECRET: "g".repeat(32),
      PPE_MINIO_ROOT_USER: "prod_ppe_minio_user",
      PPE_MINIO_ROOT_PASSWORD: "prod_ppe_minio_strong_secret_key",
    });

    assert.equal(parsed.success, true);
    if (parsed.success) {
      assert.equal(parsed.data.REDIS_PORT, 6379);
    }
  });

  it("signs presigned upload/download URLs and builds public URLs using publicEndpoint while internal client keeps internal endpoint", async () => {
    const service = new R2Service({
      endpoint: "http://ppe-minio:9000",
      publicEndpoint: "https://smart-ppe-api.example.com",
      bucketName: "ppe-evidences",
      forcePathStyle: true,
      accessKeyId: "test_access_key",
      secretAccessKey: "test_secret_key",
    });

    assert.equal(service.getEndpoint(), "http://ppe-minio:9000");
    assert.equal(
      service.getPublicEndpoint(),
      "https://smart-ppe-api.example.com",
    );

    const uploadUrl = await service.getPresignedUploadUrl(
      "files/site-1/photo.webp",
      "image/webp",
      300,
    );
    const downloadUrl = await service.getPresignedDownloadUrl(
      "files/site-1/photo.webp",
      600,
      "photo.webp",
    );
    const publicUrl = service.getPublicUrl("files/site-1/photo.webp");

    assert.ok(
      uploadUrl.startsWith(
        "https://smart-ppe-api.example.com/ppe-evidences/files/site-1/photo.webp",
      ),
    );
    assert.ok(uploadUrl.includes("X-Amz-Signature="));

    assert.ok(
      downloadUrl.startsWith(
        "https://smart-ppe-api.example.com/ppe-evidences/files/site-1/photo.webp",
      ),
    );
    assert.ok(downloadUrl.includes("X-Amz-Signature="));

    assert.equal(
      publicUrl,
      "https://smart-ppe-api.example.com/ppe-evidences/files/site-1/photo.webp",
    );
  });
});

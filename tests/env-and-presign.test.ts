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
      INTERNAL_SERVICE_TOKEN: "i".repeat(32),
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

  it("prioritizes S3/MinIO bucket and credentials over R2 config when S3_ENDPOINT is explicitly configured", async () => {
    const keys = [
      "S3_ENDPOINT",
      "S3_PUBLIC_ENDPOINT",
      "S3_BUCKET",
      "S3_ACCESS_KEY",
      "S3_SECRET_KEY",
      "PPE_MINIO_BUCKET_EVIDENCES",
    ];
    const snapshot: Record<string, string | undefined> = {};
    for (const k of keys) snapshot[k] = process.env[k];

    try {
      process.env.S3_ENDPOINT = "http://ppe-minio:9000";
      process.env.S3_PUBLIC_ENDPOINT = "http://localhost:9000";
      process.env.S3_BUCKET = "ppe-evidences";
      process.env.S3_ACCESS_KEY = "minio_explicit_user";
      process.env.S3_SECRET_KEY = "minio_explicit_secret_key_value";

      const service = new R2Service();
      assert.equal(service.getEndpoint(), "http://ppe-minio:9000");
      assert.equal(service.getPublicEndpoint(), "http://localhost:9000");
      assert.equal(service.getBucketName(), "ppe-evidences");

      const signed = await service.getPresignedUploadUrl(
        "incidents/test.jpg",
        "image/jpeg",
        300,
      );
      assert.ok(
        signed.startsWith("http://localhost:9000/ppe-evidences/incidents/test.jpg"),
      );
      assert.ok(signed.includes("minio_explicit_user"));
    } finally {
      for (const k of keys) {
        if (snapshot[k] === undefined) {
          delete process.env[k];
        } else {
          process.env[k] = snapshot[k];
        }
      }
    }
  });
});

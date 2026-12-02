-- MED-P0-01: Add site_id column and composite index for multi-site tenancy isolation on file_records
ALTER TABLE "file_records" ADD COLUMN IF NOT EXISTS "site_id" UUID;

CREATE INDEX IF NOT EXISTS "file_records_site_id_is_public_idx"
  ON "file_records"("site_id", "is_public");

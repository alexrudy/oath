CREATE TABLE "device_grants" (
    "device_code_hash" TEXT NOT NULL,
    "user_code" TEXT NOT NULL,
    "client_id" TEXT NOT NULL,
    "scope" TEXT,
    "status" TEXT NOT NULL,
    "account_id" BLOB,
    "created_at" BIGINT NOT NULL,
    "expires_at" BIGINT NOT NULL,
    "interval_ms" BIGINT NOT NULL,
    "last_polled_at" BIGINT,
    PRIMARY KEY ("device_code_hash")
);
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX "index_device_grants_by_user_code" ON "device_grants" ("user_code");
-- #[toasty::breakpoint]
CREATE INDEX "index_device_grants_by_expires_at" ON "device_grants" ("expires_at");

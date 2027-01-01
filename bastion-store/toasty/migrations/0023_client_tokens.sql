CREATE TABLE "client_tokens" (
    "id" BLOB NOT NULL,
    "client_id" TEXT NOT NULL,
    "created_by" BLOB NOT NULL,
    "name" TEXT NOT NULL,
    "hash" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "grants" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    "expires_at" BIGINT NOT NULL,
    "last_used_at" BIGINT,
    "revoked_at" BIGINT,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_client_tokens_by_client_id" ON "client_tokens" ("client_id");
-- #[toasty::breakpoint]
CREATE INDEX "index_client_tokens_by_created_by" ON "client_tokens" ("created_by");
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX "index_client_tokens_by_hash" ON "client_tokens" ("hash");
-- #[toasty::breakpoint]
CREATE INDEX "index_client_tokens_by_expires_at" ON "client_tokens" ("expires_at");

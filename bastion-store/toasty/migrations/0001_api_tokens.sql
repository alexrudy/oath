CREATE TABLE "api_tokens" (
    "id" BLOB NOT NULL,
    "account_id" BLOB NOT NULL,
    "name" TEXT NOT NULL,
    "hash" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    "expires_at" BIGINT NOT NULL,
    "last_used_at" BIGINT,
    "revoked_at" BIGINT,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_api_tokens_by_account_id" ON "api_tokens" ("account_id");
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX "index_api_tokens_by_hash" ON "api_tokens" ("hash");
-- #[toasty::breakpoint]
CREATE INDEX "index_api_tokens_by_expires_at" ON "api_tokens" ("expires_at");

CREATE TABLE "account_grants" (
    "account_id" BLOB NOT NULL,
    "client_id" TEXT NOT NULL,
    "grants" TEXT NOT NULL,
    "roles" TEXT NOT NULL,
    "updated_at" BIGINT NOT NULL,
    "updated_by" TEXT NOT NULL,
    PRIMARY KEY ("account_id", "client_id")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_account_grants_by_account_id" ON "account_grants" ("account_id");
-- #[toasty::breakpoint]
CREATE INDEX "index_account_grants_by_client_id" ON "account_grants" ("client_id");

PRAGMA foreign_keys = OFF;
-- #[toasty::breakpoint]
CREATE TABLE "_toasty_new_auth_sessions" (
    "id" BLOB NOT NULL,
    "account_id" BLOB,
    "return_to" TEXT,
    "state" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    "expires_at" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
INSERT INTO "_toasty_new_auth_sessions" ("id", "account_id", "return_to", "state", "created_at", "expires_at") SELECT "id", "account_id", "return_to", "state", "created_at", "expires_at" FROM "auth_sessions";
-- #[toasty::breakpoint]
DROP TABLE "auth_sessions";
-- #[toasty::breakpoint]
ALTER TABLE "_toasty_new_auth_sessions" RENAME TO "auth_sessions";
-- #[toasty::breakpoint]
CREATE INDEX "index_auth_sessions_by_expires_at" ON "auth_sessions" ("expires_at");
-- #[toasty::breakpoint]
PRAGMA foreign_keys = ON;

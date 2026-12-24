CREATE TABLE "audit_log" (
    "id" BLOB NOT NULL,
    "at" BIGINT NOT NULL,
    "actor_account" BLOB,
    "actor" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "target" TEXT NOT NULL,
    "detail" TEXT,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_audit_log_by_at" ON "audit_log" ("at");

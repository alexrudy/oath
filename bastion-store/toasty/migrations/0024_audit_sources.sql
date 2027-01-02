ALTER TABLE "audit_log" ADD COLUMN "client_id" TEXT;
-- #[toasty::breakpoint]
ALTER TABLE "audit_log" ADD COLUMN "received_at" BIGINT;
-- #[toasty::breakpoint]
ALTER TABLE "audit_log" ADD COLUMN "entry_id" BLOB;
-- #[toasty::breakpoint]
ALTER TABLE "audit_log" ADD COLUMN "after" TEXT;
-- #[toasty::breakpoint]
ALTER TABLE "audit_log" ADD COLUMN "before" TEXT;
-- #[toasty::breakpoint]
ALTER TABLE "audit_log" ADD COLUMN "via" TEXT;
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX "index_audit_log_by_client_id_and_entry_id" ON "audit_log" ("client_id", "entry_id");
-- #[toasty::breakpoint]
CREATE INDEX "index_audit_log_by_received_at" ON "audit_log" ("received_at");

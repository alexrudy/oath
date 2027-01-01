CREATE TABLE "client_grants" (
    "client_id" TEXT NOT NULL,
    "subject_id" TEXT NOT NULL,
    "grants" TEXT NOT NULL,
    "updated_at" BIGINT NOT NULL,
    "updated_by" TEXT NOT NULL,
    PRIMARY KEY ("client_id", "subject_id")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_client_grants_by_client_id" ON "client_grants" ("client_id");
-- #[toasty::breakpoint]
CREATE INDEX "index_client_grants_by_subject_id" ON "client_grants" ("subject_id");

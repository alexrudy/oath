ALTER TABLE "publishers" ADD COLUMN "grants" TEXT NOT NULL DEFAULT '[]';
-- #[toasty::breakpoint]
CREATE TABLE "client_grant_schemas" (
    "client_id" TEXT NOT NULL,
    "schema" TEXT NOT NULL,
    "updated_at" BIGINT NOT NULL,
    PRIMARY KEY ("client_id")
);

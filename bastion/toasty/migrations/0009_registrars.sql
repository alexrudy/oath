ALTER TABLE "oauth_clients" ADD COLUMN "namespace" TEXT NOT NULL DEFAULT '';
-- #[toasty::breakpoint]
ALTER TABLE "oauth_clients" ADD COLUMN "disabled_at" BIGINT;
-- #[toasty::breakpoint]
ALTER TABLE "oauth_clients" ADD COLUMN "disabled_reason" TEXT;
-- #[toasty::breakpoint]
ALTER TABLE "oauth_clients" ADD COLUMN "registrar_id" BLOB;
-- #[toasty::breakpoint]
CREATE INDEX "index_oauth_clients_by_registrar_id" ON "oauth_clients" ("registrar_id");
-- #[toasty::breakpoint]
CREATE TABLE "registrar_credentials" (
    "id" BLOB NOT NULL,
    "registrar_id" BLOB NOT NULL,
    "name" TEXT NOT NULL,
    "hash" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    "expires_at" BIGINT,
    "last_used_at" BIGINT,
    "revoked_at" BIGINT,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_registrar_credentials_by_registrar_id" ON "registrar_credentials" ("registrar_id");
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX "index_registrar_credentials_by_hash" ON "registrar_credentials" ("hash");
-- #[toasty::breakpoint]
CREATE TABLE "registrars" (
    "id" BLOB NOT NULL,
    "name" TEXT NOT NULL,
    "namespaces" TEXT NOT NULL,
    "ceiling" TEXT NOT NULL,
    "operations" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    "expires_at" BIGINT,
    "revoked_at" BIGINT,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX "index_registrars_by_name" ON "registrars" ("name");

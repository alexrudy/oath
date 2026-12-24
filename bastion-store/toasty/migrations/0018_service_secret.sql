ALTER TABLE "oauth_clients" ADD COLUMN "service_secret_set_at" BIGINT;
-- #[toasty::breakpoint]
ALTER TABLE "oauth_clients" ADD COLUMN "service_secret" TEXT;

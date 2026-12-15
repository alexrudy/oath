ALTER TABLE "authorization_grants" ADD COLUMN "resource" TEXT;
-- #[toasty::breakpoint]
ALTER TABLE "device_grants" ADD COLUMN "resource" TEXT;
-- #[toasty::breakpoint]
ALTER TABLE "oauth_clients" ADD COLUMN "resources" TEXT NOT NULL DEFAULT '';

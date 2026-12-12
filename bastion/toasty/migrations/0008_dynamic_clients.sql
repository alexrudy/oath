ALTER TABLE "oauth_clients" ADD COLUMN "redirect_uris" TEXT NOT NULL DEFAULT '';
-- #[toasty::breakpoint]
ALTER TABLE "oauth_clients" ADD COLUMN "registered_via" TEXT NOT NULL DEFAULT 'admin';

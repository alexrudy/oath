ALTER TABLE "signing_keys" ADD COLUMN "kind" TEXT;
-- #[toasty::breakpoint]
ALTER TABLE "signing_keys" ADD COLUMN "algorithm" TEXT;
-- #[toasty::breakpoint]
UPDATE "signing_keys" SET "kind" = 'Private', "algorithm" = 'RS256' WHERE "name" = 'jwt_private';
-- #[toasty::breakpoint]
UPDATE "signing_keys" SET "kind" = 'Cookie' WHERE "name" = 'cookie';

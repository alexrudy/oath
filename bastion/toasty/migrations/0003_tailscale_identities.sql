CREATE TABLE "tailscale_identities" (
    "id" BLOB NOT NULL,
    "account_id" BLOB NOT NULL,
    "tailnet" TEXT NOT NULL,
    "tailscale_user" BIGINT NOT NULL,
    "login_name" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX "index_tailscale_identities_by_tailnet_and_tailscale_user" ON "tailscale_identities" ("tailnet", "tailscale_user");
-- #[toasty::breakpoint]
CREATE INDEX "index_tailscale_identities_by_account_id" ON "tailscale_identities" ("account_id");

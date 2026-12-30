CREATE TABLE "tailscale_machines" (
    "id" BLOB NOT NULL,
    "identity_id" BLOB NOT NULL,
    "node" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX "index_tailscale_machines_by_identity_id_and_node" ON "tailscale_machines" ("identity_id", "node");
-- #[toasty::breakpoint]
CREATE INDEX "index_tailscale_machines_by_identity_id" ON "tailscale_machines" ("identity_id");

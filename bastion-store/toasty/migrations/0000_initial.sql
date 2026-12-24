CREATE TABLE "registration_links" (
    "token" BLOB NOT NULL,
    "registration" TEXT NOT NULL,
    "used" BOOLEAN NOT NULL,
    "created_at" BIGINT NOT NULL,
    "expires_at" BIGINT NOT NULL,
    PRIMARY KEY ("token")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_registration_links_by_expires_at" ON "registration_links" ("expires_at");
-- #[toasty::breakpoint]
CREATE TABLE "authorizations" (
    "id" BLOB NOT NULL,
    "account_id" BLOB NOT NULL,
    "client_id" TEXT NOT NULL,
    "scopes" TEXT NOT NULL,
    "granted_at" BIGINT NOT NULL,
    "last_used" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX "index_authorizations_by_account_id_and_client_id" ON "authorizations" ("account_id", "client_id");
-- #[toasty::breakpoint]
CREATE INDEX "index_authorizations_by_account_id" ON "authorizations" ("account_id");
-- #[toasty::breakpoint]
CREATE INDEX "index_authorizations_by_client_id" ON "authorizations" ("client_id");
-- #[toasty::breakpoint]
CREATE TABLE "trusted_tokens" (
    "id" BLOB NOT NULL,
    "publisher_id" BLOB NOT NULL,
    "jti" TEXT NOT NULL,
    "issued_at" BIGINT NOT NULL,
    "expires_at" BIGINT NOT NULL,
    "minted" TEXT,
    "presented" TEXT NOT NULL,
    "request" TEXT NOT NULL,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX "index_trusted_tokens_by_publisher_id_and_jti" ON "trusted_tokens" ("publisher_id", "jti");
-- #[toasty::breakpoint]
CREATE INDEX "index_trusted_tokens_by_publisher_id" ON "trusted_tokens" ("publisher_id");
-- #[toasty::breakpoint]
CREATE TABLE "auth_sessions" (
    "id" BLOB NOT NULL,
    "account_id" BLOB NOT NULL,
    "return_to" TEXT,
    "state" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    "expires_at" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_auth_sessions_by_expires_at" ON "auth_sessions" ("expires_at");
-- #[toasty::breakpoint]
CREATE TABLE "registration_sessions" (
    "token" BLOB NOT NULL,
    "session_id" BLOB NOT NULL,
    "account_id" BLOB NOT NULL,
    "passkey_name" TEXT NOT NULL,
    "return_to" TEXT,
    "state" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    "expires_at" BIGINT NOT NULL,
    PRIMARY KEY ("token")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_registration_sessions_by_expires_at" ON "registration_sessions" ("expires_at");
-- #[toasty::breakpoint]
CREATE TABLE "signing_keys" (
    "name" TEXT NOT NULL,
    "kid" BLOB NOT NULL,
    "pem" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    PRIMARY KEY ("name")
);
-- #[toasty::breakpoint]
CREATE TABLE "accounts" (
    "id" BLOB NOT NULL,
    "email" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "admin" BOOLEAN NOT NULL,
    "password" TEXT,
    "created_at" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX "index_accounts_by_email" ON "accounts" ("email");
-- #[toasty::breakpoint]
CREATE TABLE "passkeys" (
    "credential_id" TEXT NOT NULL,
    "account_id" BLOB NOT NULL,
    "name" TEXT NOT NULL,
    "passkey" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    PRIMARY KEY ("credential_id")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_passkeys_by_account_id" ON "passkeys" ("account_id");
-- #[toasty::breakpoint]
CREATE TABLE "web_keys" (
    "issuer" TEXT NOT NULL,
    "uri" TEXT NOT NULL,
    "keys" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    PRIMARY KEY ("issuer")
);
-- #[toasty::breakpoint]
CREATE TABLE "tokens" (
    "jti" BLOB NOT NULL,
    "kind" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "account_id" BLOB,
    "client_id" TEXT NOT NULL,
    "grant_id" BLOB NOT NULL,
    "scopes" TEXT NOT NULL,
    "issued_at" BIGINT NOT NULL,
    "expires_at" BIGINT NOT NULL,
    "revoked_at" BIGINT,
    PRIMARY KEY ("jti")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_tokens_by_account_id" ON "tokens" ("account_id");
-- #[toasty::breakpoint]
CREATE INDEX "index_tokens_by_client_id" ON "tokens" ("client_id");
-- #[toasty::breakpoint]
CREATE INDEX "index_tokens_by_grant_id" ON "tokens" ("grant_id");
-- #[toasty::breakpoint]
CREATE INDEX "index_tokens_by_expires_at" ON "tokens" ("expires_at");
-- #[toasty::breakpoint]
CREATE TABLE "authorization_grants" (
    "code" TEXT NOT NULL,
    "account_id" BLOB NOT NULL,
    "client_id" TEXT NOT NULL,
    "redirect_uri" TEXT NOT NULL,
    "scope" TEXT,
    "nonce" TEXT,
    "code_challenge" TEXT,
    "code_challenge_method" TEXT,
    "created_at" BIGINT NOT NULL,
    "expires_at" BIGINT NOT NULL,
    PRIMARY KEY ("code")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_authorization_grants_by_expires_at" ON "authorization_grants" ("expires_at");
-- #[toasty::breakpoint]
CREATE TABLE "oauth_clients" (
    "client_id" TEXT NOT NULL,
    "domain" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "client_secret" TEXT,
    "created_at" BIGINT NOT NULL,
    PRIMARY KEY ("client_id")
);
-- #[toasty::breakpoint]
CREATE TABLE "mail_outbox" (
    "id" BLOB NOT NULL,
    "recipient" TEXT NOT NULL,
    "sender" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "text" TEXT NOT NULL,
    "html" TEXT NOT NULL,
    "sent_at" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_mail_outbox_by_recipient" ON "mail_outbox" ("recipient");
-- #[toasty::breakpoint]
CREATE TABLE "publishers" (
    "id" BLOB NOT NULL,
    "client_id" TEXT NOT NULL,
    "issuer" TEXT NOT NULL,
    "claims" TEXT NOT NULL,
    "scopes" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    "lifetime" INTEGER NOT NULL,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_publishers_by_client_id" ON "publishers" ("client_id");

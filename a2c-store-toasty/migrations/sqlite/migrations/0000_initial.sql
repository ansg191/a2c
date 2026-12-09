CREATE TABLE "authorizations" (
    "id" TEXT NOT NULL,
    "account_id" TEXT NOT NULL,
    "order_id" TEXT NOT NULL,
    "identifier_kind" TEXT NOT NULL,
    "identifier_value" TEXT NOT NULL,
    "wildcard" BOOLEAN NOT NULL,
    "status" TEXT NOT NULL CHECK ("status" IN ('pending', 'valid', 'invalid', 'deactivated', 'expired', 'revoked')),
    "expires_seconds" INTEGER NOT NULL,
    "expires_nanos" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_authorizations_by_account_id" ON "authorizations" ("account_id");
-- #[toasty::breakpoint]
CREATE INDEX "index_authorizations_by_order_id" ON "authorizations" ("order_id");
-- #[toasty::breakpoint]
CREATE INDEX "index_authorizations_by_status" ON "authorizations" ("status");
-- #[toasty::breakpoint]
CREATE TABLE "accounts" (
    "id" TEXT NOT NULL,
    "jwk" TEXT NOT NULL,
    "thumbprint" TEXT NOT NULL,
    "status" TEXT NOT NULL CHECK ("status" IN ('valid', 'deactivated', 'revoked')),
    "contact" TEXT NOT NULL,
    "terms_of_service_agreed" BOOLEAN NOT NULL,
    "created_at_seconds" INTEGER NOT NULL,
    "created_at_nanos" INTEGER NOT NULL,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX "index_accounts_by_thumbprint" ON "accounts" ("thumbprint");
-- #[toasty::breakpoint]
CREATE TABLE "certificates" (
    "id" TEXT NOT NULL,
    "order_id" TEXT NOT NULL,
    "account_id" TEXT NOT NULL,
    "chain" TEXT NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "cert_id" TEXT,
    "not_before_seconds" INTEGER NOT NULL,
    "not_before_nanos" INTEGER NOT NULL,
    "not_after_seconds" INTEGER NOT NULL,
    "not_after_nanos" INTEGER NOT NULL,
    "issued_at_seconds" INTEGER NOT NULL,
    "issued_at_nanos" INTEGER NOT NULL,
    "revocation" BOOLEAN,
    "revocation_revoked_at_seconds" INTEGER,
    "revocation_revoked_at_nanos" INTEGER,
    "revocation_reason" INTEGER,
    "replaced_by" TEXT,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_certificates_by_order_id" ON "certificates" ("order_id");
-- #[toasty::breakpoint]
CREATE INDEX "index_certificates_by_account_id" ON "certificates" ("account_id");
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX "index_certificates_by_fingerprint" ON "certificates" ("fingerprint");
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX "index_certificates_by_cert_id" ON "certificates" ("cert_id");
-- #[toasty::breakpoint]
CREATE TABLE "challenges" (
    "id" TEXT NOT NULL,
    "authorization_id" TEXT NOT NULL,
    "position" INTEGER NOT NULL,
    "kind" TEXT NOT NULL,
    "token" TEXT NOT NULL,
    "status" TEXT NOT NULL CHECK ("status" IN ('pending', 'processing', 'valid', 'invalid')),
    "validated" BOOLEAN,
    "validated_seconds" INTEGER,
    "validated_nanos" INTEGER,
    "error" TEXT,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_challenges_by_authorization_id" ON "challenges" ("authorization_id");
-- #[toasty::breakpoint]
CREATE TABLE "nonces" (
    "nonce" TEXT NOT NULL,
    "expires_seconds" INTEGER NOT NULL,
    "expires_nanos" INTEGER NOT NULL,
    PRIMARY KEY ("nonce")
);
-- #[toasty::breakpoint]
CREATE TABLE "orders" (
    "id" TEXT NOT NULL,
    "account_id" TEXT NOT NULL,
    "status" TEXT NOT NULL CHECK ("status" IN ('pending', 'ready', 'processing', 'valid', 'invalid')),
    "expires_seconds" INTEGER NOT NULL,
    "expires_nanos" INTEGER NOT NULL,
    "identifiers" TEXT NOT NULL,
    "not_before" BOOLEAN,
    "not_before_seconds" INTEGER,
    "not_before_nanos" INTEGER,
    "not_after" BOOLEAN,
    "not_after_seconds" INTEGER,
    "not_after_nanos" INTEGER,
    "error" TEXT,
    "authorization_ids" TEXT NOT NULL,
    "certificate_id" TEXT,
    "replaces" TEXT,
    "issuance_token" TEXT,
    "created_at_seconds" INTEGER NOT NULL,
    "created_at_nanos" INTEGER NOT NULL,
    PRIMARY KEY ("id")
);
-- #[toasty::breakpoint]
CREATE INDEX "index_orders_by_account_id" ON "orders" ("account_id");
-- #[toasty::breakpoint]
CREATE INDEX "index_orders_by_status" ON "orders" ("status");

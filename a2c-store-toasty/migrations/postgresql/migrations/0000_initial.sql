CREATE TYPE "authorization_status" AS ENUM ('pending', 'valid', 'invalid', 'deactivated', 'expired', 'revoked');
CREATE TYPE "account_status" AS ENUM ('valid', 'deactivated', 'revoked');
CREATE TYPE "challenge_status" AS ENUM ('pending', 'processing', 'valid', 'invalid');
CREATE TYPE "order_status" AS ENUM ('pending', 'ready', 'processing', 'valid', 'invalid');
CREATE TABLE "accounts" (
    "id" TEXT NOT NULL,
    "jwk" TEXT NOT NULL,
    "thumbprint" TEXT NOT NULL,
    "status" "account_status" NOT NULL,
    "contact" TEXT[] NOT NULL,
    "terms_of_service_agreed" BOOLEAN NOT NULL,
    "created_at_seconds" BIGINT NOT NULL,
    "created_at_nanos" INTEGER NOT NULL,
    PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "index_accounts_by_thumbprint" ON "accounts" ("thumbprint");
CREATE TABLE "authorizations" (
    "id" TEXT NOT NULL,
    "account_id" TEXT NOT NULL,
    "order_id" TEXT NOT NULL,
    "identifier_kind" TEXT NOT NULL,
    "identifier_value" TEXT NOT NULL,
    "wildcard" BOOLEAN NOT NULL,
    "status" "authorization_status" NOT NULL,
    "expires_seconds" BIGINT NOT NULL,
    "expires_nanos" INTEGER NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
CREATE INDEX "index_authorizations_by_account_id" ON "authorizations" ("account_id");
CREATE INDEX "index_authorizations_by_order_id" ON "authorizations" ("order_id");
CREATE INDEX "index_authorizations_by_status" ON "authorizations" ("status");
CREATE TABLE "certificates" (
    "id" TEXT NOT NULL,
    "order_id" TEXT NOT NULL,
    "account_id" TEXT NOT NULL,
    "chain" TEXT[] NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "cert_id" TEXT,
    "not_before_seconds" BIGINT NOT NULL,
    "not_before_nanos" INTEGER NOT NULL,
    "not_after_seconds" BIGINT NOT NULL,
    "not_after_nanos" INTEGER NOT NULL,
    "issued_at_seconds" BIGINT NOT NULL,
    "issued_at_nanos" INTEGER NOT NULL,
    "revocation" BOOLEAN,
    "revocation_revoked_at_seconds" BIGINT,
    "revocation_revoked_at_nanos" INTEGER,
    "revocation_reason" SMALLINT,
    "replaced_by" TEXT,
    PRIMARY KEY ("id")
);
CREATE INDEX "index_certificates_by_order_id" ON "certificates" ("order_id");
CREATE INDEX "index_certificates_by_account_id" ON "certificates" ("account_id");
CREATE UNIQUE INDEX "index_certificates_by_fingerprint" ON "certificates" ("fingerprint");
CREATE UNIQUE INDEX "index_certificates_by_cert_id" ON "certificates" ("cert_id");
CREATE TABLE "challenges" (
    "id" TEXT NOT NULL,
    "authorization_id" TEXT NOT NULL,
    "position" BIGINT NOT NULL,
    "kind" TEXT NOT NULL,
    "token" TEXT NOT NULL,
    "status" "challenge_status" NOT NULL,
    "validated" BOOLEAN,
    "validated_seconds" BIGINT,
    "validated_nanos" INTEGER,
    "error" TEXT,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
CREATE INDEX "index_challenges_by_authorization_id" ON "challenges" ("authorization_id");
CREATE TABLE "nonces" (
    "nonce" TEXT NOT NULL,
    "expires_seconds" BIGINT NOT NULL,
    "expires_nanos" INTEGER NOT NULL,
    PRIMARY KEY ("nonce")
);
CREATE TABLE "orders" (
    "id" TEXT NOT NULL,
    "account_id" TEXT NOT NULL,
    "status" "order_status" NOT NULL,
    "expires_seconds" BIGINT NOT NULL,
    "expires_nanos" INTEGER NOT NULL,
    "identifiers" TEXT NOT NULL,
    "not_before" BOOLEAN,
    "not_before_seconds" BIGINT,
    "not_before_nanos" INTEGER,
    "not_after" BOOLEAN,
    "not_after_seconds" BIGINT,
    "not_after_nanos" INTEGER,
    "error" TEXT,
    "authorization_ids" TEXT[] NOT NULL,
    "certificate_id" TEXT,
    "replaces" TEXT,
    "issuance_token" TEXT,
    "created_at_seconds" BIGINT NOT NULL,
    "created_at_nanos" INTEGER NOT NULL,
    PRIMARY KEY ("id")
);
CREATE INDEX "index_orders_by_account_id" ON "orders" ("account_id");
CREATE INDEX "index_orders_by_status" ON "orders" ("status");

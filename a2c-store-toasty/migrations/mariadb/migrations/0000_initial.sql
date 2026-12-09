CREATE TABLE `orders` (
    `id` VARCHAR(191) NOT NULL,
    `account_id` VARCHAR(191) NOT NULL,
    `status` ENUM('pending', 'ready', 'processing', 'valid', 'invalid') NOT NULL,
    `expires_seconds` BIGINT NOT NULL,
    `expires_nanos` INTEGER NOT NULL,
    `identifiers` TEXT NOT NULL,
    `not_before` BOOLEAN,
    `not_before_seconds` BIGINT,
    `not_before_nanos` INTEGER,
    `not_after` BOOLEAN,
    `not_after_seconds` BIGINT,
    `not_after_nanos` INTEGER,
    `error` TEXT,
    `authorization_ids` JSON NOT NULL,
    `certificate_id` VARCHAR(191),
    `replaces` VARCHAR(191),
    `issuance_token` TEXT,
    `created_at_seconds` BIGINT NOT NULL,
    `created_at_nanos` INTEGER NOT NULL,
    PRIMARY KEY (`id`)
);
-- #[toasty::breakpoint]
CREATE INDEX `index_orders_by_account_id` ON `orders` (`account_id`);
-- #[toasty::breakpoint]
CREATE INDEX `index_orders_by_status` ON `orders` (`status`);
-- #[toasty::breakpoint]
CREATE TABLE `certificates` (
    `id` VARCHAR(191) NOT NULL,
    `order_id` VARCHAR(191) NOT NULL,
    `account_id` VARCHAR(191) NOT NULL,
    `chain` JSON NOT NULL,
    `fingerprint` VARCHAR(191) NOT NULL,
    `cert_id` VARCHAR(191),
    `not_before_seconds` BIGINT NOT NULL,
    `not_before_nanos` INTEGER NOT NULL,
    `not_after_seconds` BIGINT NOT NULL,
    `not_after_nanos` INTEGER NOT NULL,
    `issued_at_seconds` BIGINT NOT NULL,
    `issued_at_nanos` INTEGER NOT NULL,
    `revocation` BOOLEAN,
    `revocation_revoked_at_seconds` BIGINT,
    `revocation_revoked_at_nanos` INTEGER,
    `revocation_reason` TINYINT UNSIGNED,
    `replaced_by` VARCHAR(191),
    PRIMARY KEY (`id`)
);
-- #[toasty::breakpoint]
CREATE INDEX `index_certificates_by_order_id` ON `certificates` (`order_id`);
-- #[toasty::breakpoint]
CREATE INDEX `index_certificates_by_account_id` ON `certificates` (`account_id`);
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX `index_certificates_by_fingerprint` ON `certificates` (`fingerprint`);
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX `index_certificates_by_cert_id` ON `certificates` (`cert_id`);
-- #[toasty::breakpoint]
CREATE TABLE `accounts` (
    `id` VARCHAR(191) NOT NULL,
    `jwk` TEXT NOT NULL,
    `thumbprint` VARCHAR(191) NOT NULL,
    `status` ENUM('valid', 'deactivated', 'revoked') NOT NULL,
    `contact` JSON NOT NULL,
    `terms_of_service_agreed` BOOLEAN NOT NULL,
    `created_at_seconds` BIGINT NOT NULL,
    `created_at_nanos` INTEGER NOT NULL,
    PRIMARY KEY (`id`)
);
-- #[toasty::breakpoint]
CREATE UNIQUE INDEX `index_accounts_by_thumbprint` ON `accounts` (`thumbprint`);
-- #[toasty::breakpoint]
CREATE TABLE `authorizations` (
    `id` VARCHAR(191) NOT NULL,
    `account_id` VARCHAR(191) NOT NULL,
    `order_id` VARCHAR(191) NOT NULL,
    `identifier_kind` VARCHAR(191) NOT NULL,
    `identifier_value` TEXT NOT NULL,
    `wildcard` BOOLEAN NOT NULL,
    `status` ENUM('pending', 'valid', 'invalid', 'deactivated', 'expired', 'revoked') NOT NULL,
    `expires_seconds` BIGINT NOT NULL,
    `expires_nanos` INTEGER NOT NULL,
    `version` BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (`id`)
);
-- #[toasty::breakpoint]
CREATE INDEX `index_authorizations_by_account_id` ON `authorizations` (`account_id`);
-- #[toasty::breakpoint]
CREATE INDEX `index_authorizations_by_order_id` ON `authorizations` (`order_id`);
-- #[toasty::breakpoint]
CREATE INDEX `index_authorizations_by_status` ON `authorizations` (`status`);
-- #[toasty::breakpoint]
CREATE TABLE `challenges` (
    `id` VARCHAR(191) NOT NULL,
    `authorization_id` VARCHAR(191) NOT NULL,
    `position` BIGINT NOT NULL,
    `kind` VARCHAR(191) NOT NULL,
    `token` VARCHAR(191) NOT NULL,
    `status` ENUM('pending', 'processing', 'valid', 'invalid') NOT NULL,
    `validated` BOOLEAN,
    `validated_seconds` BIGINT,
    `validated_nanos` INTEGER,
    `error` TEXT,
    `version` BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (`id`)
);
-- #[toasty::breakpoint]
CREATE INDEX `index_challenges_by_authorization_id` ON `challenges` (`authorization_id`);
-- #[toasty::breakpoint]
CREATE TABLE `nonces` (
    `nonce` VARCHAR(191) NOT NULL,
    `expires_seconds` BIGINT NOT NULL,
    `expires_nanos` INTEGER NOT NULL,
    PRIMARY KEY (`nonce`)
);

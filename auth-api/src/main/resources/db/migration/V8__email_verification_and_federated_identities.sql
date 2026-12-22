-- Email verification and social account linking (#93).
--
-- users.email_verified records whether the owner proved control of the account's email address.
-- Every existing account starts unverified (default false): no address has been verified before.
-- The application clears it whenever the address changes. The audit table gets the matching
-- nullable columns, as for every other audited column; existing audit rows are left without a
-- value.
ALTER TABLE `users` ADD COLUMN `email_verified` bit(1) NOT NULL DEFAULT b'0';

ALTER TABLE `users_aud` ADD COLUMN `email_verified` bit(1) DEFAULT NULL;

ALTER TABLE `users_aud` ADD COLUMN `email_verified_mod` bit(1) DEFAULT NULL;

-- One row per verification link sent. token_hash is the SHA-256 hash (hex) of the link's random
-- token; the token itself is never stored. email_address is the address the link was sent to: the
-- link verifies the account only while the account still has that address. Not audited.
CREATE TABLE `email_verification_tokens` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `user_id` bigint NOT NULL,
  `token_hash` varchar(64) NOT NULL,
  `email_address` varchar(255) NOT NULL,
  `created_at` datetime(6) NOT NULL,
  `expires_at` datetime(6) NOT NULL,
  `used_at` datetime(6) DEFAULT NULL,
  PRIMARY KEY (`id`),
  CONSTRAINT `uk_email_verification_tokens_token_hash` UNIQUE (`token_hash`),
  KEY `idx_email_verification_tokens_user` (`user_id`),
  CONSTRAINT `fk_email_verification_tokens_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
    ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Social-login identities linked to local accounts: the provider's registration id and its stable
-- subject for the user. Each identity is linked to at most one account. Existing social-login
-- accounts have no row yet; their identity is linked on the next sign-in if the linking policy
-- (app.auth.social.linking-policy) allows it. Not audited.
CREATE TABLE `user_federated_identities` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `user_id` bigint NOT NULL,
  `provider` varchar(64) NOT NULL,
  `provider_subject` varchar(255) NOT NULL,
  `created_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  CONSTRAINT `uk_user_federated_identities_provider_subject` UNIQUE (`provider`, `provider_subject`),
  KEY `idx_user_federated_identities_user` (`user_id`),
  CONSTRAINT `fk_user_federated_identities_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
    ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

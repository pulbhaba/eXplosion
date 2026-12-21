-- TOTP multi-factor authentication (#14).
-- user_mfa holds one row per account that has started or finished MFA setup: the active and the
-- pending TOTP secret (both AES-256-GCM encrypted by the application, Base64 of IV and
-- ciphertext), whether MFA is enabled and since when, and the time step of the last accepted code
-- (replay protection). user_mfa_recovery_codes holds the single-use recovery codes as keyed
-- HMAC-SHA256 hex hashes. Neither table is audited. Rows are removed with their account (ON DELETE CASCADE), so
-- deleting a user keeps working. New tables only: existing data is not touched.
CREATE TABLE `user_mfa` (
  `user_id` bigint NOT NULL,
  `secret` varchar(255) DEFAULT NULL,
  `pending_secret` varchar(255) DEFAULT NULL,
  `enabled` bit(1) NOT NULL,
  `enabled_at` datetime(6) DEFAULT NULL,
  `last_used_step` bigint DEFAULT NULL,
  `created_time` datetime DEFAULT NULL,
  `last_updated_time` datetime DEFAULT NULL,
  PRIMARY KEY (`user_id`),
  CONSTRAINT `fk_user_mfa_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `user_mfa_recovery_codes` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `user_id` bigint NOT NULL,
  `code_hash` varchar(64) NOT NULL,
  `used_at` datetime(6) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_user_mfa_recovery_codes_user` (`user_id`),
  CONSTRAINT `fk_user_mfa_recovery_codes_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
    ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

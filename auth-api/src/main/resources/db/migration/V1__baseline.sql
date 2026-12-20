-- Baseline schema: the tables the service had before Flyway owned the schema.
--
-- Generated from MySQL 8.0 after the pre-Flyway build created the schema with
-- spring.jpa.hibernate.ddl-auto=update (JPA entities, Envers audit tables and the
-- user_sequence table) plus the Spring Authorization Server 1.5 schema scripts, then
-- cleaned up from `mysqldump --no-data`. Constraint and index names are the ones
-- Hibernate generated, so later migrations can refer to them in every database.
--
-- Databases created before Flyway already hold these tables: Flyway baselines them at
-- version 1 (spring.flyway.baseline-on-migrate) and never runs this script there; V2 adds
-- the columns older builds did not create. An empty database runs it. The collation is
-- pinned to the MySQL 8.0 default that pre-Flyway databases use; it decides how usernames
-- compare under the unique key. Never edit this file; add a new V<n>__<description>.sql.

-- Hibernate table-backed sequence for AbstractEntity ids (MySQL has no sequences).
-- Hibernate seeds it with the generator's initialValue when it creates the table.
CREATE TABLE `user_sequence` (
  `next_val` bigint DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

INSERT INTO `user_sequence` (`next_val`) VALUES (100000);

CREATE TABLE `users` (
  `id` bigint NOT NULL,
  `created_by` varchar(255) DEFAULT NULL,
  `created_time` datetime DEFAULT NULL,
  `last_updated_by` varchar(255) DEFAULT NULL,
  `last_updated_time` datetime DEFAULT NULL,
  `account_non_expired` bit(1) DEFAULT NULL,
  `account_non_locked` bit(1) DEFAULT NULL,
  `credentials_non_expired` bit(1) DEFAULT NULL,
  `display_name` varchar(200) DEFAULT NULL,
  `email_address` varchar(255) DEFAULT NULL,
  `enabled` bit(1) DEFAULT NULL,
  `failed_login_attempts` int NOT NULL,
  `first_name` varchar(255) DEFAULT NULL,
  `last_name` varchar(255) DEFAULT NULL,
  `locked_until` datetime(6) DEFAULT NULL,
  `password` varchar(255) DEFAULT NULL,
  `phone_number` varchar(255) DEFAULT NULL,
  `username` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `UKr43af9ap4edm43mmtq01oddj6` (`username`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `roles` (
  `role` enum('ROLE_ADMIN','ROLE_EDITOR','ROLE_POWER_USER','ROLE_USER') NOT NULL,
  PRIMARY KEY (`role`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `user_roles` (
  `user_id` bigint NOT NULL,
  `role` enum('ROLE_ADMIN','ROLE_EDITOR','ROLE_POWER_USER','ROLE_USER') NOT NULL,
  PRIMARY KEY (`user_id`,`role`),
  KEY `FKaq6gmj85gm0d11gvpe4rj8l2n` (`role`),
  CONSTRAINT `FKaq6gmj85gm0d11gvpe4rj8l2n` FOREIGN KEY (`role`) REFERENCES `roles` (`role`),
  CONSTRAINT `FKhfh9dx7w3ubf1co1vdev94g3f` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `password_change_request` (
  `id` bigint NOT NULL,
  `created_by` varchar(255) DEFAULT NULL,
  `created_time` datetime DEFAULT NULL,
  `last_updated_by` varchar(255) DEFAULT NULL,
  `last_updated_time` datetime DEFAULT NULL,
  `email_notification_sent` datetime(6) DEFAULT NULL,
  `expired` bit(1) DEFAULT NULL,
  `password_changed` bit(1) DEFAULT NULL,
  `random_string` varchar(20) DEFAULT NULL,
  `user_id` bigint DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `FK2amxmsuwy0nc1cvf485x9qj5v` (`user_id`),
  CONSTRAINT `FK2amxmsuwy0nc1cvf485x9qj5v` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `role_update_requests` (
  `id` bigint NOT NULL,
  `created_by` varchar(255) DEFAULT NULL,
  `created_time` datetime DEFAULT NULL,
  `last_updated_by` varchar(255) DEFAULT NULL,
  `last_updated_time` datetime DEFAULT NULL,
  `evidence` varchar(2048) DEFAULT NULL,
  `requested_role` enum('ROLE_ADMIN','ROLE_EDITOR','ROLE_POWER_USER','ROLE_USER') NOT NULL,
  `resolution_reason` varchar(1024) DEFAULT NULL,
  `resolved_at` datetime DEFAULT NULL,
  `resolved_by` varchar(255) DEFAULT NULL,
  `status` enum('APPROVED','PENDING','REJECTED') NOT NULL,
  `user_id` bigint NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_role_update_requests_user_status` (`user_id`,`status`),
  KEY `idx_role_update_requests_status` (`status`),
  CONSTRAINT `FKrj48coy0yslp9y881v5nw9gwh` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `revoked_jwt_tokens` (
  `token_id` varchar(128) NOT NULL,
  `expires_at` datetime(6) NOT NULL,
  PRIMARY KEY (`token_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Hibernate Envers revision table and audit tables.
CREATE TABLE `revinfo` (
  `rev` int NOT NULL AUTO_INCREMENT,
  `revtstmp` bigint DEFAULT NULL,
  PRIMARY KEY (`rev`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `users_aud` (
  `id` bigint NOT NULL,
  `rev` int NOT NULL,
  `revtype` tinyint DEFAULT NULL,
  `account_non_expired` bit(1) DEFAULT NULL,
  `account_non_expired_mod` bit(1) DEFAULT NULL,
  `account_non_locked` bit(1) DEFAULT NULL,
  `account_non_locked_mod` bit(1) DEFAULT NULL,
  `credentials_non_expired` bit(1) DEFAULT NULL,
  `credentials_non_expired_mod` bit(1) DEFAULT NULL,
  `display_name` varchar(200) DEFAULT NULL,
  `display_name_mod` bit(1) DEFAULT NULL,
  `email_address` varchar(255) DEFAULT NULL,
  `email_address_mod` bit(1) DEFAULT NULL,
  `enabled` bit(1) DEFAULT NULL,
  `enabled_mod` bit(1) DEFAULT NULL,
  `failed_login_attempts` int DEFAULT NULL,
  `failed_login_attempts_mod` bit(1) DEFAULT NULL,
  `first_name` varchar(255) DEFAULT NULL,
  `first_name_mod` bit(1) DEFAULT NULL,
  `last_name` varchar(255) DEFAULT NULL,
  `last_name_mod` bit(1) DEFAULT NULL,
  `locked_until` datetime(6) DEFAULT NULL,
  `locked_until_mod` bit(1) DEFAULT NULL,
  `password` varchar(255) DEFAULT NULL,
  `password_mod` bit(1) DEFAULT NULL,
  `phone_number` varchar(255) DEFAULT NULL,
  `phone_number_mod` bit(1) DEFAULT NULL,
  `username` varchar(255) DEFAULT NULL,
  `username_mod` bit(1) DEFAULT NULL,
  `authorities_mod` bit(1) DEFAULT NULL,
  PRIMARY KEY (`rev`,`id`),
  CONSTRAINT `FKc4vk4tui2la36415jpgm9leoq` FOREIGN KEY (`rev`) REFERENCES `revinfo` (`rev`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `roles_aud` (
  `role` enum('ROLE_ADMIN','ROLE_EDITOR','ROLE_POWER_USER','ROLE_USER') NOT NULL,
  `rev` int NOT NULL,
  `revtype` tinyint DEFAULT NULL,
  PRIMARY KEY (`rev`,`role`),
  CONSTRAINT `FKt0mnl3rej2p0h9gxnbalf2kdd` FOREIGN KEY (`rev`) REFERENCES `revinfo` (`rev`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `user_roles_aud` (
  `rev` int NOT NULL,
  `user_id` bigint NOT NULL,
  `role` enum('ROLE_ADMIN','ROLE_EDITOR','ROLE_POWER_USER','ROLE_USER') NOT NULL,
  `revtype` tinyint DEFAULT NULL,
  PRIMARY KEY (`rev`,`user_id`,`role`),
  CONSTRAINT `FKox6xyy64fyq0y3dvv5ve53a0h` FOREIGN KEY (`rev`) REFERENCES `revinfo` (`rev`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `password_change_request_aud` (
  `id` bigint NOT NULL,
  `rev` int NOT NULL,
  `revtype` tinyint DEFAULT NULL,
  `email_notification_sent` datetime(6) DEFAULT NULL,
  `email_notification_sent_mod` bit(1) DEFAULT NULL,
  `expired` bit(1) DEFAULT NULL,
  `expired_mod` bit(1) DEFAULT NULL,
  `password_changed` bit(1) DEFAULT NULL,
  `password_changed_mod` bit(1) DEFAULT NULL,
  `random_string` varchar(20) DEFAULT NULL,
  `random_string_mod` bit(1) DEFAULT NULL,
  `user_id` bigint DEFAULT NULL,
  `user_mod` bit(1) DEFAULT NULL,
  PRIMARY KEY (`rev`,`id`),
  CONSTRAINT `FKqdejhhymgbxkw8wpexs3krd2d` FOREIGN KEY (`rev`) REFERENCES `revinfo` (`rev`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `role_update_requests_aud` (
  `id` bigint NOT NULL,
  `rev` int NOT NULL,
  `revtype` tinyint DEFAULT NULL,
  `evidence` varchar(2048) DEFAULT NULL,
  `evidence_mod` bit(1) DEFAULT NULL,
  `requested_role` enum('ROLE_ADMIN','ROLE_EDITOR','ROLE_POWER_USER','ROLE_USER') DEFAULT NULL,
  `requested_role_mod` bit(1) DEFAULT NULL,
  `resolution_reason` varchar(1024) DEFAULT NULL,
  `resolution_reason_mod` bit(1) DEFAULT NULL,
  `resolved_at` datetime DEFAULT NULL,
  `resolved_at_mod` bit(1) DEFAULT NULL,
  `resolved_by` varchar(255) DEFAULT NULL,
  `resolved_by_mod` bit(1) DEFAULT NULL,
  `status` enum('APPROVED','PENDING','REJECTED') DEFAULT NULL,
  `status_mod` bit(1) DEFAULT NULL,
  `user_id` bigint DEFAULT NULL,
  `user_mod` bit(1) DEFAULT NULL,
  PRIMARY KEY (`rev`,`id`),
  CONSTRAINT `FKkrbsivukv2o1hjconqt73oxbv` FOREIGN KEY (`rev`) REFERENCES `revinfo` (`rev`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Spring Authorization Server 1.5 JDBC tables (oauth2-authorization-schema.sql,
-- oauth2-authorization-consent-schema.sql, oauth2-registered-client-schema.sql) as MySQL
-- stores them.
CREATE TABLE `oauth2_registered_client` (
  `id` varchar(100) NOT NULL,
  `client_id` varchar(100) NOT NULL,
  `client_id_issued_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `client_secret` varchar(200) DEFAULT NULL,
  `client_secret_expires_at` timestamp NULL DEFAULT NULL,
  `client_name` varchar(200) NOT NULL,
  `client_authentication_methods` varchar(1000) NOT NULL,
  `authorization_grant_types` varchar(1000) NOT NULL,
  `redirect_uris` varchar(1000) DEFAULT NULL,
  `post_logout_redirect_uris` varchar(1000) DEFAULT NULL,
  `scopes` varchar(1000) NOT NULL,
  `client_settings` varchar(2000) NOT NULL,
  `token_settings` varchar(2000) NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `oauth2_authorization_consent` (
  `registered_client_id` varchar(100) NOT NULL,
  `principal_name` varchar(200) NOT NULL,
  `authorities` varchar(1000) NOT NULL,
  PRIMARY KEY (`registered_client_id`,`principal_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `oauth2_authorization` (
  `id` varchar(100) NOT NULL,
  `registered_client_id` varchar(100) NOT NULL,
  `principal_name` varchar(200) NOT NULL,
  `authorization_grant_type` varchar(100) NOT NULL,
  `authorized_scopes` varchar(1000) DEFAULT NULL,
  `attributes` blob,
  `state` varchar(500) DEFAULT NULL,
  `authorization_code_value` blob,
  `authorization_code_issued_at` timestamp NULL DEFAULT NULL,
  `authorization_code_expires_at` timestamp NULL DEFAULT NULL,
  `authorization_code_metadata` blob,
  `access_token_value` blob,
  `access_token_issued_at` timestamp NULL DEFAULT NULL,
  `access_token_expires_at` timestamp NULL DEFAULT NULL,
  `access_token_metadata` blob,
  `access_token_type` varchar(100) DEFAULT NULL,
  `access_token_scopes` varchar(1000) DEFAULT NULL,
  `oidc_id_token_value` blob,
  `oidc_id_token_issued_at` timestamp NULL DEFAULT NULL,
  `oidc_id_token_expires_at` timestamp NULL DEFAULT NULL,
  `oidc_id_token_metadata` blob,
  `refresh_token_value` blob,
  `refresh_token_issued_at` timestamp NULL DEFAULT NULL,
  `refresh_token_expires_at` timestamp NULL DEFAULT NULL,
  `refresh_token_metadata` blob,
  `user_code_value` blob,
  `user_code_issued_at` timestamp NULL DEFAULT NULL,
  `user_code_expires_at` timestamp NULL DEFAULT NULL,
  `user_code_metadata` blob,
  `device_code_value` blob,
  `device_code_issued_at` timestamp NULL DEFAULT NULL,
  `device_code_expires_at` timestamp NULL DEFAULT NULL,
  `device_code_metadata` blob,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

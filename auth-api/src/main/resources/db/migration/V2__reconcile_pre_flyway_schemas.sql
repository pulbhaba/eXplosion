-- Brings databases created before Flyway to the V1 shape.
--
-- Flyway baselines a pre-Flyway database at version 1 without checking it, but
-- ddl-auto=update only ever added what the build that last started had mapped. A database
-- last started by an older build therefore misses later additions. Comparing the schema of
-- auth release v0.1.0 (the release production ran) with V1 on MySQL 8.0 found only the pen
-- name columns (#49): users.display_name, users_aud.display_name and
-- users_aud.display_name_mod. Every other table, column, index, constraint and the table
-- collation matched.
--
-- Each change is guarded by an information_schema check, so this script is a no-op on a
-- database created by V1 or by a build that already had the columns. MySQL has no
-- ADD COLUMN IF NOT EXISTS, hence the prepared statements.

SET @stmt = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE `users` ADD COLUMN `display_name` varchar(200) DEFAULT NULL AFTER `credentials_non_expired`',
    'DO 0')
  FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'users' AND column_name = 'display_name');
PREPARE reconcile FROM @stmt;
EXECUTE reconcile;
DEALLOCATE PREPARE reconcile;

SET @stmt = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE `users_aud` ADD COLUMN `display_name` varchar(200) DEFAULT NULL AFTER `credentials_non_expired_mod`',
    'DO 0')
  FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'users_aud' AND column_name = 'display_name');
PREPARE reconcile FROM @stmt;
EXECUTE reconcile;
DEALLOCATE PREPARE reconcile;

SET @stmt = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE `users_aud` ADD COLUMN `display_name_mod` bit(1) DEFAULT NULL AFTER `display_name`',
    'DO 0')
  FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'users_aud' AND column_name = 'display_name_mod');
PREPARE reconcile FROM @stmt;
EXECUTE reconcile;
DEALLOCATE PREPARE reconcile;

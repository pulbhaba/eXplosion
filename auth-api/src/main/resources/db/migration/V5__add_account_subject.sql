-- Immutable opaque account subject (#87).
-- users.subject is the account's public identifier: a random (version 4) UUID in its 36-character
-- text form, unique, never changed. Clients with the opaque subject type receive it as the tokens'
-- sub; clients with the username subject type keep receiving the username. New accounts get one
-- from the application when they are stored; existing accounts get one here.
--
-- The backfill builds each UUID from RANDOM_BYTES (the server's cryptographic random generator),
-- evaluated per row, rather than UUID(), whose version 1 values expose the server's MAC address and
-- the time. The audit table gets the matching nullable columns, as for every other audited column;
-- existing audit rows are left without a subject.
ALTER TABLE `users` ADD COLUMN `subject` varchar(36) DEFAULT NULL;

UPDATE `users`
SET `subject` = LOWER(CONCAT(
    HEX(RANDOM_BYTES(4)), '-',
    HEX(RANDOM_BYTES(2)), '-',
    '4', SUBSTRING(HEX(RANDOM_BYTES(2)), 2), '-',
    SUBSTRING('89AB', 1 + (ASCII(RANDOM_BYTES(1)) & 3), 1), SUBSTRING(HEX(RANDOM_BYTES(2)), 2), '-',
    HEX(RANDOM_BYTES(6))))
WHERE `subject` IS NULL;

ALTER TABLE `users` MODIFY COLUMN `subject` varchar(36) NOT NULL;

ALTER TABLE `users` ADD CONSTRAINT `uk_users_subject` UNIQUE (`subject`);

ALTER TABLE `users_aud` ADD COLUMN `subject` varchar(36) DEFAULT NULL;

ALTER TABLE `users_aud` ADD COLUMN `subject_mod` bit(1) DEFAULT NULL;

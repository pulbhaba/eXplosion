-- Configurable roles (#94): role names are validated against app.auth.roles instead of a fixed
-- set, so the role columns become varchar(64) instead of enum('ROLE_ADMIN','ROLE_EDITOR',
-- 'ROLE_POWER_USER','ROLE_USER'). Stored values are unchanged. The foreign key from user_roles to
-- roles is dropped while the referenced column changes type and then recreated under its name.
ALTER TABLE `user_roles` DROP FOREIGN KEY `FKaq6gmj85gm0d11gvpe4rj8l2n`;

ALTER TABLE `roles` MODIFY `role` varchar(64) NOT NULL;
ALTER TABLE `user_roles` MODIFY `role` varchar(64) NOT NULL;
ALTER TABLE `role_update_requests` MODIFY `requested_role` varchar(64) NOT NULL;
ALTER TABLE `roles_aud` MODIFY `role` varchar(64) NOT NULL;
ALTER TABLE `user_roles_aud` MODIFY `role` varchar(64) NOT NULL;
ALTER TABLE `role_update_requests_aud` MODIFY `requested_role` varchar(64) DEFAULT NULL;

ALTER TABLE `user_roles`
  ADD CONSTRAINT `FKaq6gmj85gm0d11gvpe4rj8l2n` FOREIGN KEY (`role`) REFERENCES `roles` (`role`);

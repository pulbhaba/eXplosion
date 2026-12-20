-- Widen the Spring Authorization Server token and attribute columns from BLOB (64 KiB) to
-- MEDIUMBLOB (16 MiB), as the Authorization Server documentation recommends for MySQL.
-- attributes holds the serialized principal, including social-login user attributes, and an
-- authorization that does not fit can no longer be saved (#66). MODIFY keeps the data and the
-- nullability (every column stays nullable, default NULL); on a column that is already
-- MEDIUMBLOB it changes nothing.
ALTER TABLE `oauth2_authorization`
  MODIFY `attributes` mediumblob,
  MODIFY `authorization_code_value` mediumblob,
  MODIFY `authorization_code_metadata` mediumblob,
  MODIFY `access_token_value` mediumblob,
  MODIFY `access_token_metadata` mediumblob,
  MODIFY `oidc_id_token_value` mediumblob,
  MODIFY `oidc_id_token_metadata` mediumblob,
  MODIFY `refresh_token_value` mediumblob,
  MODIFY `refresh_token_metadata` mediumblob,
  MODIFY `user_code_value` mediumblob,
  MODIFY `user_code_metadata` mediumblob,
  MODIFY `device_code_value` mediumblob,
  MODIFY `device_code_metadata` mediumblob;

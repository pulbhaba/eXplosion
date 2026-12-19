package com.akbo.auth.dto;

import lombok.Data;
import lombok.ToString;

/** A signed-in account's request to replace its password. */
@Data
public class AccountPasswordChangeDto {
    @ToString.Exclude private String currentPassword;
    @ToString.Exclude private String newPassword;
}

package com.akbo.auth.dto;

import lombok.Getter;

/**
 * Account roles. Roles are independent: none implies another, so an account holds exactly the
 * rights of the roles assigned to it.
 */
@Getter
public enum Role {
    ROLE_ADMIN("ROLE_ADMIN", "Administration only: user management and role-request approval"),
    ROLE_EDITOR("ROLE_EDITOR", "Writer rights: creating and publishing novels and chapters"),
    ROLE_POWER_USER("ROLE_POWER_USER", "Reserved; grants no rights"),
    ROLE_USER("ROLE_USER", "Reader rights: reading published novels and chapters");

    private String roleName;
    private String roleDescription;

    Role(final String roleName, final String roleDescription) {
        this.roleName = roleName;
        this.roleDescription = roleDescription;
    }
}

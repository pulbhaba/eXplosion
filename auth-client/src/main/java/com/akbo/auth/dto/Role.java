package com.akbo.auth.dto;

/**
 * Role names. Roles are plain strings (for example {@code "ROLE_ADMIN"}): the service validates
 * them against the roles it is configured with ({@code app.auth.roles}), so a deployment can define
 * its own beyond the two core roles. Roles are independent: none implies another, so an account
 * holds exactly the rights of the roles assigned to it.
 *
 * <p>This class replaces the former {@code Role} enum. DTO fields that carried the enum are now
 * {@code String}; the JSON representation is unchanged.
 */
public final class Role {

    /** Prefix every role name starts with. */
    public static final String PREFIX = "ROLE_";

    /** Core role: user management and role-request approval. Always defined. */
    public static final String ROLE_ADMIN = "ROLE_ADMIN";

    /** Core role: a regular account. Always defined. */
    public static final String ROLE_USER = "ROLE_USER";

    /**
     * Albedo role, defined only under the {@code albedo} profile.
     *
     * @deprecated a deployment-specific role name kept for existing Albedo consumers; use the name
     *     string directly.
     */
    @Deprecated public static final String ROLE_EDITOR = "ROLE_EDITOR";

    /**
     * Albedo role, defined only under the {@code albedo} profile.
     *
     * @deprecated a deployment-specific role name kept for existing Albedo consumers; use the name
     *     string directly.
     */
    @Deprecated public static final String ROLE_POWER_USER = "ROLE_POWER_USER";

    private Role() {}
}

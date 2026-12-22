package com.akbo.auth.api.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

/**
 * Roles beyond the core roles, bound from {@code app.auth.roles[<i>].*}.
 *
 * <p>{@code ROLE_ADMIN} and {@code ROLE_USER} always exist, configured or not. An entry with one of
 * those names overrides its description (and requestability); any other entry adds a role. {@link
 * RoleCatalog} validates the list at startup.
 */
@Getter
@Setter
@ConfigurationProperties(prefix = "app.auth")
public class AuthRolesProperties {

    /** The configured roles. */
    private List<Role> roles = new ArrayList<>();

    /** One configured role. */
    @Getter
    @Setter
    public static class Role {

        /** The role name: {@code ROLE_} followed by upper-case letters, digits and underscores. */
        private String name;

        /** What the role grants. */
        private String description = "";

        /** Whether an account may request the role through the role-request flow. */
        private boolean requestable;

        /** Whether an administrator may grant and revoke the role through user management. */
        private boolean assignable = true;
    }
}

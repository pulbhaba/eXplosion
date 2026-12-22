package com.akbo.auth.api.config;

import com.akbo.auth.dto.Role;
import com.akbo.auth.exception.BadRequestException;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The roles this deployment defines: {@code ROLE_ADMIN} and {@code ROLE_USER} plus the roles from
 * {@code app.auth.roles}. Every role name the service accepts, from a request body, a path or the
 * command line, is validated here. Invalid configuration (a malformed or duplicate name, or a name
 * that is too long) fails startup.
 */
@Component
public class RoleCatalog {

    static final Pattern NAME = Pattern.compile("ROLE_[A-Z0-9_]+");
    static final int MAX_NAME_LENGTH = 64;

    private static final String ADMIN_DESCRIPTION =
            "Administration only: user management and role-request approval";
    private static final String USER_DESCRIPTION = "Regular account";

    private final Map<String, RoleDefinition> roles = new LinkedHashMap<>();

    public RoleCatalog(final AuthRolesProperties properties) {
        roles.put(
                Role.ROLE_ADMIN,
                new RoleDefinition(Role.ROLE_ADMIN, ADMIN_DESCRIPTION, false, true));
        roles.put(
                Role.ROLE_USER, new RoleDefinition(Role.ROLE_USER, USER_DESCRIPTION, false, true));
        final List<String> seen = new ArrayList<>();
        final List<AuthRolesProperties.Role> configured = properties.getRoles();
        for (int i = 0; i < configured.size(); i++) {
            final AuthRolesProperties.Role role = configured.get(i);
            final String name = role.getName();
            if (name == null || name.length() > MAX_NAME_LENGTH || !NAME.matcher(name).matches()) {
                throw new IllegalStateException(
                        "app.auth.roles["
                                + i
                                + "].name must be ROLE_ followed by upper-case letters, digits or"
                                + " underscores (at most "
                                + MAX_NAME_LENGTH
                                + " characters): "
                                + name);
            }
            if (seen.contains(name)) {
                throw new IllegalStateException(
                        "app.auth.roles[" + i + "].name is configured twice: " + name);
            }
            if (Role.ROLE_ADMIN.equals(name) && role.isRequestable()) {
                throw new IllegalStateException(
                        "app.auth.roles[" + i + "]: " + Role.ROLE_ADMIN + " cannot be requestable");
            }
            seen.add(name);
            roles.put(
                    name,
                    new RoleDefinition(
                            name,
                            role.getDescription() == null ? "" : role.getDescription(),
                            role.isRequestable(),
                            role.isAssignable()));
        }
    }

    /** All defined roles in definition order: the core roles first, then the configured ones. */
    public List<RoleDefinition> all() {
        return List.copyOf(roles.values());
    }

    /** Whether {@code name} is a defined role. */
    public boolean isDefined(final String name) {
        return name != null && roles.containsKey(name);
    }

    /** The definition of {@code name}, or a 400 that names the defined roles. */
    public RoleDefinition require(final String name) {
        final RoleDefinition role = name == null ? null : roles.get(name);
        if (role == null) {
            throw new BadRequestException(
                    "Unknown role"
                            + (name == null ? "" : " " + name)
                            + ". Defined roles: "
                            + String.join(", ", roles.keySet())
                            + ".");
        }
        return role;
    }

    /** The definition of {@code name} when an administrator may grant it, else a 400. */
    public RoleDefinition requireAssignable(final String name) {
        final RoleDefinition role = require(name);
        if (!role.assignable()) {
            throw new BadRequestException(
                    "Role "
                            + name
                            + " cannot be assigned. Assignable roles: "
                            + String.join(", ", assignableNames())
                            + ".");
        }
        return role;
    }

    /** The definition of {@code name} when it can be requested, else a 400. */
    public RoleDefinition requireRequestable(final String name) {
        final RoleDefinition role = require(name);
        if (!role.requestable()) {
            final List<String> requestable =
                    roles.values().stream()
                            .filter(RoleDefinition::requestable)
                            .map(RoleDefinition::name)
                            .toList();
            throw new BadRequestException(
                    requestable.isEmpty()
                            ? "No role can be requested."
                            : "Role "
                                    + name
                                    + " cannot be requested. Requestable roles: "
                                    + String.join(", ", requestable)
                                    + ".");
        }
        return role;
    }

    /** The names of the roles an administrator may grant. */
    public List<String> assignableNames() {
        return roles.values().stream()
                .filter(RoleDefinition::assignable)
                .map(RoleDefinition::name)
                .toList();
    }

    /** One defined role. */
    public record RoleDefinition(
            String name, String description, boolean requestable, boolean assignable) {}
}

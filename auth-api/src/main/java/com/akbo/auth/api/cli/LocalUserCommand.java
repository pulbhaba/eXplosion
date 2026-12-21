package com.akbo.auth.api.cli;

import com.akbo.auth.dto.Role;

import java.util.Set;

/** Parsed local-user command. Passwords are deliberately not stored in this value. */
public record LocalUserCommand(
        Action action,
        String username,
        Set<Role> roles,
        String email,
        String firstName,
        String lastName,
        boolean enabled,
        boolean readPasswordFromStdin) {

    public enum Action {
        ADD,
        ENABLE,
        DISABLE,
        MFA_RESET,
        HELP
    }

    public LocalUserCommand {
        roles = roles == null ? Set.of() : Set.copyOf(roles);
    }

    public static LocalUserCommand help() {
        return new LocalUserCommand(Action.HELP, null, Set.of(), null, null, null, true, false);
    }
}

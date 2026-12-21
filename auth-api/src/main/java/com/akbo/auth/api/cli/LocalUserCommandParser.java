package com.akbo.auth.api.cli;

import com.akbo.auth.dto.Role;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/** Parses the args accepted by the headless {@code local-user} command. */
public final class LocalUserCommandParser {

    public static final String USAGE =
            """
            Usage:
              java -jar auth-api.jar local-user add --username <name> [--role <role>]... [options]
              java -jar auth-api.jar local-user enable --username <name>
              java -jar auth-api.jar local-user disable --username <name>
              java -jar auth-api.jar local-user mfa-reset --username <name>
              java -jar auth-api.jar local-user --help

            Commands:
              add        Create a local account
              enable     Allow an existing account to sign in
              disable    Prevent an existing account from signing in
              mfa-reset  Turn off two-step sign-in for an account that lost its
                         authenticator and recovery codes, and revoke its stored
                         tokens; the user can enable it again afterwards

            Options for add:
              --username <name>     Required
              --role <role>         Repeatable; accepts ROLE_ADMIN or ADMIN. Defaults to ROLE_USER
              --email <address>
              --first-name <name>
              --last-name <name>
              --disabled            Create the account without sign-in access
              --password-stdin      Read the password from the first line of stdin
              Omit --password-stdin to enter the password at an interactive console prompt

            Options for enable, disable and mfa-reset:
              --username <name>     Required

            Passwords are never accepted as command-line arguments.
            Exit status: 0 success, 2 invalid input, 1 database/runtime error.
            """;

    private static final String ROLE_PREFIX = "ROLE_";
    private static final String PASSWORD_ARGUMENT_ERROR =
            "Passwords are not accepted as command-line arguments; use --password-stdin or "
                    + "the interactive prompt.";

    private LocalUserCommandParser() {
        // Utility class.
    }

    public static boolean isInvocation(final String[] args) {
        return args != null && args.length > 0 && "local-user".equals(args[0]);
    }

    public static LocalUserCommand parse(final String[] args) {
        if (!isInvocation(args)) {
            throw new LocalUserCliException("Expected the 'local-user' command.");
        }
        if (args.length == 1 || containsHelp(args)) {
            return LocalUserCommand.help();
        }

        final String command = args[1];
        return switch (command) {
            case "add" -> parseAdd(Arrays.copyOfRange(args, 2, args.length));
            case "enable" -> parseToggle(command, Arrays.copyOfRange(args, 2, args.length), true);
            case "disable" -> parseToggle(command, Arrays.copyOfRange(args, 2, args.length), false);
            case "mfa-reset" ->
                    usernameCommand(
                            LocalUserCommand.Action.MFA_RESET,
                            parseUsername(command, Arrays.copyOfRange(args, 2, args.length)));
            default ->
                    throw new LocalUserCliException("Unknown local-user command: " + command + ".");
        };
    }

    private static LocalUserCommand parseAdd(final String[] args) {
        String username = null;
        String email = null;
        String firstName = null;
        String lastName = null;
        boolean disabled = false;
        boolean passwordFromStdin = false;
        final Set<Role> roles = new LinkedHashSet<>();

        for (int index = 0; index < args.length; index++) {
            final String argument = args[index];
            final String option = optionName(argument);
            if (isPasswordOption(option)) {
                throw new LocalUserCliException(PASSWORD_ARGUMENT_ERROR);
            }

            switch (option) {
                case "--username" -> {
                    ensureNotAlreadySet(username, option);
                    username = nextValue(argument, option, args, index);
                    index = consumedIndex(argument, index);
                }
                case "--role" -> {
                    final String roleValue = nextValue(argument, option, args, index);
                    index = consumedIndex(argument, index);
                    addRoles(roles, roleValue);
                }
                case "--email" -> {
                    ensureNotAlreadySet(email, option);
                    email = nextValue(argument, option, args, index);
                    index = consumedIndex(argument, index);
                }
                case "--first-name" -> {
                    ensureNotAlreadySet(firstName, option);
                    firstName = nextValue(argument, option, args, index);
                    index = consumedIndex(argument, index);
                }
                case "--last-name" -> {
                    ensureNotAlreadySet(lastName, option);
                    lastName = nextValue(argument, option, args, index);
                    index = consumedIndex(argument, index);
                }
                case "--disabled" -> {
                    ensureFlagHasNoValue(argument, option);
                    disabled = true;
                }
                case "--password-stdin" -> {
                    ensureFlagHasNoValue(argument, option);
                    passwordFromStdin = true;
                }
                default -> throw unknownOption(argument);
            }
        }

        if (username == null || username.isBlank()) {
            throw new LocalUserCliException("--username is required.");
        }
        if (roles.isEmpty()) {
            roles.add(Role.ROLE_USER);
        }
        return new LocalUserCommand(
                LocalUserCommand.Action.ADD,
                username,
                roles,
                email,
                firstName,
                lastName,
                !disabled,
                passwordFromStdin);
    }

    private static LocalUserCommand parseToggle(
            final String command, final String[] args, final boolean enabled) {
        return usernameCommand(
                enabled ? LocalUserCommand.Action.ENABLE : LocalUserCommand.Action.DISABLE,
                parseUsername(command, args));
    }

    /** Parses the arguments of a command that takes only {@code --username}. */
    private static String parseUsername(final String command, final String[] args) {
        String username = null;
        for (int index = 0; index < args.length; index++) {
            final String argument = args[index];
            final String option = optionName(argument);
            if (!"--username".equals(option)) {
                if (option.startsWith("-")) {
                    throw new LocalUserCliException(
                            "Unexpected option for " + command + ": " + option + ".");
                }
                throw new LocalUserCliException(
                        "Unexpected positional argument for " + command + ".");
            }
            ensureNotAlreadySet(username, option);
            username = nextValue(argument, option, args, index);
            index = consumedIndex(argument, index);
        }
        if (username == null || username.isBlank()) {
            throw new LocalUserCliException("--username is required.");
        }
        return username;
    }

    private static LocalUserCommand usernameCommand(
            final LocalUserCommand.Action action, final String username) {
        return new LocalUserCommand(
                action,
                username,
                Set.of(),
                null,
                null,
                null,
                action != LocalUserCommand.Action.DISABLE,
                false);
    }

    private static void addRoles(final Set<Role> roles, final String value) {
        final String[] values = value.split(",", -1);
        for (final String roleValue : values) {
            if (roleValue.isBlank()) {
                throw new LocalUserCliException("Role name cannot be blank.");
            }
            roles.add(parseRole(roleValue));
        }
    }

    private static Role parseRole(final String value) {
        String normalized = value.trim().toUpperCase(Locale.ROOT).replace('-', '_');
        if (!normalized.startsWith(ROLE_PREFIX)) {
            normalized = ROLE_PREFIX + normalized;
        }
        try {
            return Role.valueOf(normalized);
        } catch (IllegalArgumentException e) {
            throw new LocalUserCliException(
                    "Unknown role '"
                            + value.trim()
                            + "'. Valid roles: ROLE_ADMIN, ROLE_EDITOR, ROLE_POWER_USER, "
                            + "ROLE_USER.");
        }
    }

    private static String nextValue(
            final String argument, final String option, final String[] args, final int index) {
        final int equalsIndex = argument.indexOf('=');
        if (equalsIndex >= 0) {
            final String value = argument.substring(equalsIndex + 1).trim();
            if (value.isEmpty()) {
                throw new LocalUserCliException(option + " requires a value.");
            }
            return value;
        }
        if (index + 1 >= args.length || args[index + 1].startsWith("-")) {
            throw new LocalUserCliException(option + " requires a value.");
        }
        final String value = args[index + 1].trim();
        if (value.isEmpty()) {
            throw new LocalUserCliException(option + " requires a value.");
        }
        return value;
    }

    private static int consumedIndex(final String argument, final int index) {
        return argument.indexOf('=') >= 0 ? index : index + 1;
    }

    private static void ensureNotAlreadySet(final String currentValue, final String option) {
        if (currentValue != null) {
            throw new LocalUserCliException(option + " was specified more than once.");
        }
    }

    private static void ensureFlagHasNoValue(final String argument, final String option) {
        if (argument.indexOf('=') >= 0) {
            throw new LocalUserCliException(option + " does not take a value.");
        }
    }

    private static String optionName(final String argument) {
        final int equalsIndex = argument.indexOf('=');
        return equalsIndex >= 0 ? argument.substring(0, equalsIndex) : argument;
    }

    private static boolean isPasswordOption(final String option) {
        return "--password".equals(option)
                || "-p".equals(option)
                || (option.startsWith("-p") && !option.startsWith("--"));
    }

    private static LocalUserCliException unknownOption(final String argument) {
        final String option = optionName(argument);
        if (!option.startsWith("-")) {
            return new LocalUserCliException("Unexpected positional argument.");
        }
        return new LocalUserCliException("Unknown option: " + option + ".");
    }

    private static boolean containsHelp(final String[] args) {
        for (int index = 1; index < args.length; index++) {
            if ("--help".equals(args[index]) || "-h".equals(args[index])) {
                return true;
            }
        }
        return false;
    }
}

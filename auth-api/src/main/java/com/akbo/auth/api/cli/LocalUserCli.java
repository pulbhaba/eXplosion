package com.akbo.auth.api.cli;

import com.akbo.auth.dto.Role;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.stream.Collectors;

/** Executes parsed local-user commands and handles password input. */
public class LocalUserCli {

    @FunctionalInterface
    public interface ConsolePasswordReader {
        char[] readPassword(String prompt);
    }

    private final LocalUserCommandService commandService;
    private final InputStream input;
    private final ConsolePasswordReader consolePasswordReader;
    private final PrintStream out;
    private final PrintStream err;

    public LocalUserCli(
            final LocalUserCommandService commandService,
            final InputStream input,
            final ConsolePasswordReader consolePasswordReader,
            final PrintStream out,
            final PrintStream err) {
        this.commandService = commandService;
        this.input = input;
        this.consolePasswordReader = consolePasswordReader;
        this.out = out;
        this.err = err;
    }

    public int execute(final LocalUserCommand command) {
        try {
            switch (command.action()) {
                case ADD -> createUser(command);
                case ENABLE -> setEnabled(command.username(), true);
                case DISABLE -> setEnabled(command.username(), false);
                case MFA_RESET -> resetMfa(command.username());
                case HELP -> out.print(LocalUserCommandParser.USAGE);
                default -> throw new LocalUserCliException("Unsupported command.");
            }
            return 0;
        } catch (LocalUserCliException e) {
            err.println("Error: " + e.getMessage());
            return 2;
        } catch (RuntimeException e) {
            err.println(
                    "Error: the local user operation failed. Check the database configuration "
                            + "and try again.");
            return 1;
        }
    }

    private void createUser(final LocalUserCommand command) {
        final String password = readPassword(command);
        final LocalUserCommandService.UserSummary summary =
                commandService.addUser(
                        command.username(),
                        password,
                        command.roles(),
                        command.email(),
                        command.firstName(),
                        command.lastName(),
                        command.enabled());
        final String roles =
                summary.roles().stream().map(Role::name).sorted().collect(Collectors.joining(", "));
        out.println(
                "Created local user '"
                        + summary.username()
                        + "' ("
                        + (summary.enabled() ? "enabled" : "disabled")
                        + "; roles: "
                        + roles
                        + ").");
    }

    private void setEnabled(final String username, final boolean enabled) {
        final LocalUserCommandService.UserSummary summary =
                commandService.setEnabled(username, enabled);
        out.println(
                (summary.enabled() ? "Enabled" : "Disabled")
                        + " local user '"
                        + summary.username()
                        + "'.");
    }

    private void resetMfa(final String username) {
        final LocalUserCommandService.MfaResetSummary summary = commandService.resetMfa(username);
        if (!summary.hadMfa()) {
            out.println(
                    "Two-step sign-in was not set up for local user '"
                            + summary.username()
                            + "'; nothing to reset.");
            return;
        }
        out.println(
                "Reset two-step sign-in for local user '"
                        + summary.username()
                        + "' and revoked "
                        + summary.revokedAuthorizations()
                        + " stored authorization(s). Sign-in sessions already open on the"
                        + " running service last until they end or the service restarts.");
    }

    private String readPassword(final LocalUserCommand command) {
        if (command.readPasswordFromStdin()) {
            return readPasswordFromStdin();
        }
        if (consolePasswordReader == null) {
            throw new LocalUserCliException(
                    "No interactive console is available. Pipe the password and use "
                            + "--password-stdin.");
        }

        final char[] password = consolePasswordReader.readPassword("Password: ");
        if (password == null) {
            throw new LocalUserCliException("Password input was cancelled.");
        }
        char[] confirmation = null;
        try {
            confirmation = consolePasswordReader.readPassword("Confirm password: ");
            if (confirmation == null) {
                throw new LocalUserCliException("Password input was cancelled.");
            }
            if (!Arrays.equals(password, confirmation)) {
                throw new LocalUserCliException("Passwords do not match.");
            }
            return new String(password);
        } finally {
            Arrays.fill(password, '\0');
            if (confirmation != null) {
                Arrays.fill(confirmation, '\0');
            }
        }
    }

    private String readPasswordFromStdin() {
        final BufferedReader reader =
                new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8));
        try {
            final String password = reader.readLine();
            if (password == null) {
                throw new LocalUserCliException("No password was provided on stdin.");
            }
            return password;
        } catch (IOException e) {
            throw new LocalUserCliException("Could not read the password from stdin.");
        }
    }
}

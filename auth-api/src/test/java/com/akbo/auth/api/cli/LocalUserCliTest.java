package com.akbo.auth.api.cli;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import com.akbo.auth.api.cli.LocalUserCommandService.UserSummary;
import com.akbo.auth.dto.Role;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

@ExtendWith(MockitoExtension.class)
class LocalUserCliTest {

    private static final String PASSWORD = "StrongPassword1!";

    @Mock LocalUserCommandService commandService;

    private ByteArrayOutputStream outBytes;
    private ByteArrayOutputStream errBytes;
    private PrintStream out;
    private PrintStream err;

    @BeforeEach
    void setUp() {
        outBytes = new ByteArrayOutputStream();
        errBytes = new ByteArrayOutputStream();
        out = new PrintStream(outBytes, true, StandardCharsets.UTF_8);
        err = new PrintStream(errBytes, true, StandardCharsets.UTF_8);
    }

    @Test
    void add_readsPasswordFromStdinAndNeverPrintsIt() {
        LocalUserCommand command =
                LocalUserCommandParser.parse(
                        new String[] {
                            "local-user",
                            "add",
                            "--username",
                            "admin",
                            "--role",
                            "admin",
                            "--password-stdin"
                        });
        when(commandService.addUser(
                        eq("admin"),
                        eq(PASSWORD),
                        eq(Set.of(Role.ROLE_ADMIN)),
                        isNull(),
                        isNull(),
                        isNull(),
                        eq(true)))
                .thenReturn(new UserSummary("admin", true, Set.of(Role.ROLE_ADMIN)));

        int exitCode =
                cli(
                                new ByteArrayInputStream(
                                        (PASSWORD + "\n").getBytes(StandardCharsets.UTF_8)),
                                null)
                        .execute(command);

        assertThat(exitCode).isZero();
        assertThat(outBytes.toString(StandardCharsets.UTF_8))
                .contains("Created local user 'admin'")
                .contains("roles: ROLE_ADMIN")
                .doesNotContain(PASSWORD);
        assertThat(errBytes.toString(StandardCharsets.UTF_8)).isEmpty();
    }

    @Test
    void add_readsConfirmedPasswordFromInteractiveConsole() {
        LocalUserCommand command =
                LocalUserCommandParser.parse(
                        new String[] {"local-user", "add", "--username", "alice"});
        Deque<char[]> responses =
                new ArrayDeque<>(List.of(PASSWORD.toCharArray(), PASSWORD.toCharArray()));
        LocalUserCli.ConsolePasswordReader console = prompt -> responses.removeFirst();
        when(commandService.addUser(
                        eq("alice"),
                        eq(PASSWORD),
                        eq(Set.of(Role.ROLE_USER)),
                        isNull(),
                        isNull(),
                        isNull(),
                        eq(true)))
                .thenReturn(new UserSummary("alice", true, Set.of(Role.ROLE_USER)));

        int exitCode = cli(InputStream.nullInputStream(), console).execute(command);

        assertThat(exitCode).isZero();
        assertThat(outBytes.toString(StandardCharsets.UTF_8))
                .contains("Created local user 'alice'");
        assertThat(outBytes.toString(StandardCharsets.UTF_8)).doesNotContain(PASSWORD);
    }

    @Test
    void add_rejectsMismatchedConsolePasswords() {
        LocalUserCommand command =
                LocalUserCommandParser.parse(
                        new String[] {"local-user", "add", "--username", "alice"});
        Deque<char[]> responses =
                new ArrayDeque<>(
                        List.of(PASSWORD.toCharArray(), "DifferentPassword1!".toCharArray()));
        LocalUserCli.ConsolePasswordReader console = prompt -> responses.removeFirst();

        int exitCode = cli(InputStream.nullInputStream(), console).execute(command);

        assertThat(exitCode).isEqualTo(2);
        assertThat(errBytes.toString(StandardCharsets.UTF_8)).contains("Passwords do not match");
        assertThat(outBytes.toString(StandardCharsets.UTF_8)).isEmpty();
        verifyNoInteractions(commandService);
    }

    @Test
    void add_stopsImmediatelyWhenInitialConsolePromptIsCancelled() {
        LocalUserCommand command =
                LocalUserCommandParser.parse(
                        new String[] {"local-user", "add", "--username", "alice"});
        AtomicInteger prompts = new AtomicInteger();
        LocalUserCli.ConsolePasswordReader console =
                prompt -> {
                    prompts.incrementAndGet();
                    return null;
                };

        int exitCode = cli(InputStream.nullInputStream(), console).execute(command);

        assertThat(exitCode).isEqualTo(2);
        assertThat(prompts).hasValue(1);
        assertThat(errBytes.toString(StandardCharsets.UTF_8)).contains("cancelled");
        verifyNoInteractions(commandService);
    }

    @Test
    void add_withoutStdinOrConsole_returnsUsageError() {
        LocalUserCommand command =
                LocalUserCommandParser.parse(
                        new String[] {"local-user", "add", "--username", "alice"});

        int exitCode = cli(InputStream.nullInputStream(), null).execute(command);

        assertThat(exitCode).isEqualTo(2);
        assertThat(errBytes.toString(StandardCharsets.UTF_8)).contains("--password-stdin");
        verifyNoInteractions(commandService);
    }

    @Test
    void add_withEmptyStdin_returnsUsageError() {
        LocalUserCommand command =
                LocalUserCommandParser.parse(
                        new String[] {
                            "local-user", "add", "--username", "alice", "--password-stdin"
                        });

        int exitCode = cli(InputStream.nullInputStream(), null).execute(command);

        assertThat(exitCode).isEqualTo(2);
        assertThat(errBytes.toString(StandardCharsets.UTF_8))
                .contains("No password was provided on stdin");
        verifyNoInteractions(commandService);
    }

    @Test
    void disable_updatesSignInState() {
        LocalUserCommand command =
                LocalUserCommandParser.parse(
                        new String[] {"local-user", "disable", "--username", "alice"});
        when(commandService.setEnabled("alice", false))
                .thenReturn(new UserSummary("alice", false, Set.of(Role.ROLE_USER)));

        int exitCode = cli(InputStream.nullInputStream(), null).execute(command);

        assertThat(exitCode).isZero();
        assertThat(outBytes.toString(StandardCharsets.UTF_8))
                .contains("Disabled local user 'alice'");
        verify(commandService).setEnabled("alice", false);
    }

    @Test
    void mfaReset_reportsRevokedAuthorizations() {
        LocalUserCommand command =
                LocalUserCommandParser.parse(
                        new String[] {"local-user", "mfa-reset", "--username", "alice"});
        when(commandService.resetMfa("alice"))
                .thenReturn(new LocalUserCommandService.MfaResetSummary("alice", true, 2));

        int exitCode = cli(InputStream.nullInputStream(), null).execute(command);

        assertThat(exitCode).isZero();
        assertThat(outBytes.toString(StandardCharsets.UTF_8))
                .contains("Reset two-step sign-in for local user 'alice'")
                .contains("revoked 2 stored authorization(s)");
        verify(commandService).resetMfa("alice");
    }

    @Test
    void mfaReset_withoutMfa_saysThereWasNothingToReset() {
        LocalUserCommand command =
                LocalUserCommandParser.parse(
                        new String[] {"local-user", "mfa-reset", "--username", "bob"});
        when(commandService.resetMfa("bob"))
                .thenReturn(new LocalUserCommandService.MfaResetSummary("bob", false, 0));

        int exitCode = cli(InputStream.nullInputStream(), null).execute(command);

        assertThat(exitCode).isZero();
        assertThat(outBytes.toString(StandardCharsets.UTF_8)).contains("nothing to reset");
    }

    @Test
    void enable_updatesSignInState() {
        LocalUserCommand command =
                LocalUserCommandParser.parse(
                        new String[] {"local-user", "enable", "--username", "alice"});
        when(commandService.setEnabled("alice", true))
                .thenReturn(new UserSummary("alice", true, Set.of(Role.ROLE_USER)));

        int exitCode = cli(InputStream.nullInputStream(), null).execute(command);

        assertThat(exitCode).isZero();
        assertThat(outBytes.toString(StandardCharsets.UTF_8))
                .contains("Enabled local user 'alice'");
        verify(commandService).setEnabled("alice", true);
    }

    @Test
    void serviceValidationError_returnsExitCodeTwo() {
        LocalUserCommand command =
                LocalUserCommandParser.parse(
                        new String[] {
                            "local-user", "add", "--username", "alice", "--password-stdin"
                        });
        when(commandService.addUser(
                        anyString(), anyString(), anySet(), any(), any(), any(), anyBoolean()))
                .thenThrow(new LocalUserCliException("User already exists: alice."));

        int exitCode =
                cli(
                                new ByteArrayInputStream(
                                        (PASSWORD + "\n").getBytes(StandardCharsets.UTF_8)),
                                null)
                        .execute(command);

        assertThat(exitCode).isEqualTo(2);
        assertThat(errBytes.toString(StandardCharsets.UTF_8)).contains("User already exists");
        assertThat(outBytes.toString(StandardCharsets.UTF_8)).isEmpty();
    }

    @Test
    void unexpectedRuntimeFailure_returnsExitCodeOneWithoutDetails() {
        LocalUserCommand command =
                LocalUserCommandParser.parse(
                        new String[] {"local-user", "disable", "--username", "alice"});
        when(commandService.setEnabled("alice", false))
                .thenThrow(new IllegalStateException("sensitive database detail"));

        int exitCode = cli(InputStream.nullInputStream(), null).execute(command);

        assertThat(exitCode).isEqualTo(1);
        assertThat(errBytes.toString(StandardCharsets.UTF_8))
                .contains("operation failed")
                .doesNotContain("sensitive database detail");
    }

    private LocalUserCli cli(
            final InputStream input, final LocalUserCli.ConsolePasswordReader console) {
        return new LocalUserCli(commandService, input, console, out, err);
    }
}

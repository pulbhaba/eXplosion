package com.akbo.auth.api.cli;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import com.akbo.auth.dto.Role;
import org.junit.jupiter.api.Test;

class LocalUserCommandParserTest {

    @Test
    void isInvocation_onlyMatchesFirstArgument() {
        assertThat(LocalUserCommandParser.isInvocation(new String[] {"local-user"})).isTrue();
        assertThat(LocalUserCommandParser.isInvocation(new String[] {"--help"})).isFalse();
        assertThat(LocalUserCommandParser.isInvocation(new String[0])).isFalse();
    }

    @Test
    void add_usesUserRoleAndEnabledDefaults() {
        LocalUserCommand command =
                LocalUserCommandParser.parse(
                        new String[] {"local-user", "add", "--username", "alice"});

        assertThat(command.action()).isEqualTo(LocalUserCommand.Action.ADD);
        assertThat(command.username()).isEqualTo("alice");
        assertThat(command.roles()).containsExactly(Role.ROLE_USER);
        assertThat(command.enabled()).isTrue();
        assertThat(command.readPasswordFromStdin()).isFalse();
    }

    @Test
    void add_parsesAllOptionsAndRoleNames() {
        LocalUserCommand command =
                LocalUserCommandParser.parse(
                        new String[] {
                            "local-user",
                            "add",
                            "--username=admin",
                            "--role",
                            "admin",
                            "--role=ROLE_EDITOR,user",
                            "--email",
                            "admin@example.com",
                            "--first-name",
                            "Ada",
                            "--last-name=Lovelace",
                            "--disabled",
                            "--password-stdin"
                        });

        assertThat(command.username()).isEqualTo("admin");
        assertThat(command.roles())
                .containsExactlyInAnyOrder(Role.ROLE_ADMIN, Role.ROLE_EDITOR, Role.ROLE_USER);
        assertThat(command.email()).isEqualTo("admin@example.com");
        assertThat(command.firstName()).isEqualTo("Ada");
        assertThat(command.lastName()).isEqualTo("Lovelace");
        assertThat(command.enabled()).isFalse();
        assertThat(command.readPasswordFromStdin()).isTrue();
    }

    @Test
    void enableAndDisable_parseUsername() {
        LocalUserCommand enable =
                LocalUserCommandParser.parse(
                        new String[] {"local-user", "enable", "--username", "alice"});
        LocalUserCommand disable =
                LocalUserCommandParser.parse(
                        new String[] {"local-user", "disable", "--username=alice"});

        assertThat(enable.action()).isEqualTo(LocalUserCommand.Action.ENABLE);
        assertThat(enable.username()).isEqualTo("alice");
        assertThat(enable.enabled()).isTrue();
        assertThat(disable.action()).isEqualTo(LocalUserCommand.Action.DISABLE);
        assertThat(disable.username()).isEqualTo("alice");
        assertThat(disable.enabled()).isFalse();
    }

    @Test
    void mfaReset_parsesUsernameAndRejectsOtherArguments() {
        LocalUserCommand reset =
                LocalUserCommandParser.parse(
                        new String[] {"local-user", "mfa-reset", "--username", "alice"});

        assertThat(reset.action()).isEqualTo(LocalUserCommand.Action.MFA_RESET);
        assertThat(reset.username()).isEqualTo("alice");
        assertThatThrownBy(
                        () ->
                                LocalUserCommandParser.parse(
                                        new String[] {"local-user", "mfa-reset"}))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("--username is required");
        assertThatThrownBy(
                        () ->
                                LocalUserCommandParser.parse(
                                        new String[] {"local-user", "mfa-reset", "alice"}))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("positional");
    }

    @Test
    void help_isAvailableWithoutCommandOptions() {
        assertThat(LocalUserCommandParser.parse(new String[] {"local-user"}).action())
                .isEqualTo(LocalUserCommand.Action.HELP);
        assertThat(LocalUserCommandParser.parse(new String[] {"local-user", "--help"}).action())
                .isEqualTo(LocalUserCommand.Action.HELP);
        assertThat(
                        LocalUserCommandParser.parse(new String[] {"local-user", "add", "--help"})
                                .action())
                .isEqualTo(LocalUserCommand.Action.HELP);
    }

    @Test
    void add_requiresUsername() {
        assertThatThrownBy(
                        () ->
                                LocalUserCommandParser.parse(
                                        new String[] {"local-user", "add", "--role", "admin"}))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("--username is required");
    }

    @Test
    void add_rejectsUnknownRole() {
        assertThatThrownBy(
                        () ->
                                LocalUserCommandParser.parse(
                                        new String[] {
                                            "local-user",
                                            "add",
                                            "--username",
                                            "alice",
                                            "--role",
                                            "owner"
                                        }))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("Unknown role");
    }

    @Test
    void add_rejectsPasswordArgumentsWithoutEchoingTheValue() {
        String secret = "SecretPassword1!";

        assertThatThrownBy(
                        () ->
                                LocalUserCommandParser.parse(
                                        new String[] {
                                            "local-user",
                                            "add",
                                            "--username",
                                            "alice",
                                            "--password=" + secret
                                        }))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("not accepted as command-line arguments")
                .hasMessageNotContaining(secret);

        assertThatThrownBy(
                        () ->
                                LocalUserCommandParser.parse(
                                        new String[] {
                                            "local-user",
                                            "add",
                                            "--username",
                                            "alice",
                                            "-p" + secret
                                        }))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("not accepted as command-line arguments")
                .hasMessageNotContaining(secret);
    }

    @Test
    void add_rejectsUnknownOptionsWithoutEchoingTheirValues() {
        String secret = "SecretPassword1!";

        assertThatThrownBy(
                        () ->
                                LocalUserCommandParser.parse(
                                        new String[] {
                                            "local-user",
                                            "add",
                                            "--username",
                                            "alice",
                                            "--token=" + secret
                                        }))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessage("Unknown option: --token.")
                .hasMessageNotContaining(secret);
    }

    @Test
    void enable_rejectsAddOptionsAndMissingUsername() {
        assertThatThrownBy(
                        () -> LocalUserCommandParser.parse(new String[] {"local-user", "enable"}))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("--username is required");
        assertThatThrownBy(
                        () ->
                                LocalUserCommandParser.parse(
                                        new String[] {
                                            "local-user",
                                            "enable",
                                            "--username",
                                            "alice",
                                            "--disabled"
                                        }))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("Unexpected option");
    }

    @Test
    void unknownCommand_isRejected() {
        assertThatThrownBy(
                        () ->
                                LocalUserCommandParser.parse(
                                        new String[] {
                                            "local-user", "promote", "--username", "alice"
                                        }))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("Unknown local-user command");
    }

    @Test
    void positionalValue_isRejectedWithoutEchoingIt() {
        String secret = "SecretPassword1!";

        assertThatThrownBy(
                        () ->
                                LocalUserCommandParser.parse(
                                        new String[] {
                                            "local-user", "add", "--username", "alice", secret
                                        }))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessage("Unexpected positional argument.")
                .hasMessageNotContaining(secret);
    }
}

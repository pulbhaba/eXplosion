package com.akbo.auth.api.cli;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import com.akbo.auth.api.cli.LocalUserCommandService.UserSummary;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.entity.UserMfa;
import com.akbo.auth.dao.entity.UserMfaRecoveryCode;
import com.akbo.auth.dao.entity.UserRole;
import com.akbo.auth.dao.repository.UserMfaRecoveryCodeRepository;
import com.akbo.auth.dao.repository.UserMfaRepository;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.Role;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.web.context.WebApplicationContext;

import java.util.Set;

@SpringBootTest(
        classes = AuthCliConfiguration.class,
        webEnvironment = SpringBootTest.WebEnvironment.NONE)
@TestPropertySource(
        locations = "classpath:application-test.properties",
        properties = "spring.datasource.url=jdbc:h2:mem:auth-cli-db;DB_CLOSE_DELAY=-1;MODE=MYSQL")
class LocalUserCommandServiceIntegrationTest {

    private static final String PASSWORD = "StrongPassword1!";

    @Autowired LocalUserCommandService commandService;
    @Autowired UserRepository userRepository;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired ApplicationContext applicationContext;
    @Autowired UserMfaRepository userMfaRepository;
    @Autowired UserMfaRecoveryCodeRepository recoveryCodeRepository;
    @Autowired JdbcTemplate jdbcTemplate;

    @Test
    void cliContext_isNotAWebApplication() {
        assertThat(applicationContext).isNotInstanceOf(WebApplicationContext.class);
    }

    @Test
    void addUser_persistsEncodedPasswordRoleAndDisabledState() {
        UserSummary summary =
                commandService.addUser(
                        "cli-admin",
                        PASSWORD,
                        Set.of(Role.ROLE_ADMIN),
                        "admin@example.com",
                        "Ada",
                        "Lovelace",
                        false);

        assertThat(summary.username()).isEqualTo("cli-admin");
        assertThat(summary.enabled()).isFalse();
        assertThat(summary.roles()).containsExactly(Role.ROLE_ADMIN);

        User stored = userRepository.findByUsername("cli-admin").orElseThrow();
        assertThat(stored.getPassword()).isNotEqualTo(PASSWORD).startsWith("{argon2}$argon2id$");
        assertThat(passwordEncoder.matches(PASSWORD, stored.getPassword())).isTrue();
        assertThat(stored.getEmailAddress()).isEqualTo("admin@example.com");
        assertThat(stored.getFirstName()).isEqualTo("Ada");
        assertThat(stored.getLastName()).isEqualTo("Lovelace");
        assertThat(stored.isEnabled()).isFalse();
        assertThat(stored.getAuthorities())
                .extracting(UserRole::getRole)
                .containsExactly(Role.ROLE_ADMIN);
    }

    @Test
    void addUser_defaultsToUserRoleAndRejectsDuplicateUsername() {
        UserSummary summary =
                commandService.addUser("cli-user", PASSWORD, Set.of(), null, null, null, true);

        assertThat(summary.roles()).containsExactly(Role.ROLE_USER);
        assertThat(summary.enabled()).isTrue();

        assertThatThrownBy(
                        () ->
                                commandService.addUser(
                                        "cli-user",
                                        PASSWORD,
                                        Set.of(Role.ROLE_USER),
                                        null,
                                        null,
                                        null,
                                        true))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("already exists");
        assertThat(userRepository.findByUsername("cli-user")).isPresent();
    }

    @Test
    void addUser_rejectsWeakPasswordBeforePersisting() {
        assertThatThrownBy(
                        () ->
                                commandService.addUser(
                                        "cli-weak",
                                        "weak",
                                        Set.of(Role.ROLE_USER),
                                        null,
                                        null,
                                        null,
                                        true))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("at least 12 characters");
        assertThat(userRepository.findByUsername("cli-weak")).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"ab", "bad name", "bad/name", "bad..name", "bad.", ".bad", "üser"})
    void addUser_rejectsUsernameOutsidePolicy(final String username) {
        assertThatThrownBy(
                        () ->
                                commandService.addUser(
                                        username, PASSWORD, Set.of(), null, null, null, true))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageStartingWith("Invalid username");
        assertThat(userRepository.findByUsername(username)).isEmpty();
    }

    @Test
    void addUser_rejectsReservedUsername() {
        assertThatThrownBy(
                        () ->
                                commandService.addUser(
                                        "Me", PASSWORD, Set.of(), null, null, null, true))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("reserved");
        assertThat(userRepository.findByUsername("Me")).isEmpty();
    }

    @Test
    void addUser_rejectsUsernameDifferingOnlyInCase() {
        commandService.addUser("cli-case", PASSWORD, Set.of(), null, null, null, true);

        assertThatThrownBy(
                        () ->
                                commandService.addUser(
                                        "CLI-Case", PASSWORD, Set.of(), null, null, null, true))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("already exists");
        assertThat(userRepository.findByUsername("CLI-Case")).isEmpty();
    }

    @Test
    void setEnabled_stillManagesAccountCreatedBeforeThePolicy() {
        User legacy = new User();
        legacy.setUsername("legacy user@example");
        legacy.setPassword(passwordEncoder.encode(PASSWORD));
        legacy.setEnabled(true);
        userRepository.saveAndFlush(legacy);

        assertThat(commandService.setEnabled("legacy user@example", false).enabled()).isFalse();
    }

    @Test
    void setEnabled_togglesExistingUserAndRejectsMissingUser() {
        commandService.addUser(
                "cli-toggle", PASSWORD, Set.of(Role.ROLE_USER), null, null, null, true);

        assertThat(commandService.setEnabled("cli-toggle", false).enabled()).isFalse();
        assertThat(userRepository.findByUsername("cli-toggle").orElseThrow().isEnabled()).isFalse();
        assertThat(commandService.setEnabled("cli-toggle", true).enabled()).isTrue();
        assertThat(userRepository.findByUsername("cli-toggle").orElseThrow().isEnabled()).isTrue();

        assertThatThrownBy(() -> commandService.setEnabled("missing-user", false))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("not found");
    }

    @Test
    void resetMfa_removesMfaStateAndCodesAndRevokesStoredAuthorizations() {
        commandService.addUser("cli-mfa", PASSWORD, Set.of(), null, null, null, true);
        Long userId = userRepository.findByUsername("cli-mfa").orElseThrow().getId();
        UserMfa mfa = new UserMfa(userId);
        mfa.setSecret("encrypted");
        mfa.setEnabled(true);
        userMfaRepository.saveAndFlush(mfa);
        recoveryCodeRepository.saveAndFlush(new UserMfaRecoveryCode(userId, "a".repeat(64)));
        insertAuthorization("cli-mfa-authorization", "cli-mfa");
        insertAuthorization("other-authorization", "someone-else");

        LocalUserCommandService.MfaResetSummary summary = commandService.resetMfa("cli-mfa");

        assertThat(summary.hadMfa()).isTrue();
        assertThat(summary.revokedAuthorizations()).isEqualTo(1);
        assertThat(userMfaRepository.findById(userId)).isEmpty();
        assertThat(recoveryCodeRepository.countByUserIdAndUsedAtIsNull(userId)).isZero();
        assertThat(authorizationCount("cli-mfa")).isZero();
        assertThat(authorizationCount("someone-else")).isEqualTo(1);
    }

    @Test
    void resetMfa_withoutMfaChangesNothingAndRejectsMissingUser() {
        commandService.addUser("cli-no-mfa", PASSWORD, Set.of(), null, null, null, true);
        insertAuthorization("cli-no-mfa-authorization", "cli-no-mfa");

        LocalUserCommandService.MfaResetSummary summary = commandService.resetMfa("cli-no-mfa");

        assertThat(summary.hadMfa()).isFalse();
        assertThat(authorizationCount("cli-no-mfa")).isEqualTo(1);
        assertThatThrownBy(() -> commandService.resetMfa("missing-user"))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("not found");
    }

    private void insertAuthorization(final String id, final String principal) {
        jdbcTemplate.update(
                "insert into oauth2_authorization (id, registered_client_id, principal_name,"
                        + " authorization_grant_type) values (?, 'client', ?, 'password')",
                id,
                principal);
    }

    private int authorizationCount(final String principal) {
        return jdbcTemplate.queryForObject(
                "select count(*) from oauth2_authorization where principal_name = ?",
                Integer.class,
                principal);
    }
}

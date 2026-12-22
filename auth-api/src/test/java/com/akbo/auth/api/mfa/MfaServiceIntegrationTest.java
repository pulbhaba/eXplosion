package com.akbo.auth.api.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.entity.UserMfa;
import com.akbo.auth.dao.repository.UserMfaRecoveryCodeRepository;
import com.akbo.auth.dao.repository.UserMfaRepository;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.exception.BadRequestException;
import com.akbo.auth.exception.ConflictException;
import com.akbo.auth.exception.NotFoundException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration;
import org.springframework.boot.autoconfigure.security.servlet.UserDetailsServiceAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/** {@link MfaService} on H2: wiring, the entities, the row lock query and the full flows. */
@SpringBootTest(
        classes = MfaServiceIntegrationTest.TestConfig.class,
        webEnvironment = SpringBootTest.WebEnvironment.NONE)
@TestPropertySource(
        locations = "classpath:application-test.properties",
        properties = {
            "spring.datasource.url=jdbc:h2:mem:auth-mfa-db;DB_CLOSE_DELAY=-1;MODE=MYSQL",
            "app.auth.mfa.encryption-key=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "app.auth.mfa.issuer=Albedo Test"
        })
class MfaServiceIntegrationTest {

    /** Minimal JPA context with the MFA beans and a clock the tests move. */
    @EnableAutoConfiguration(
            exclude = {SecurityAutoConfiguration.class, UserDetailsServiceAutoConfiguration.class})
    @EntityScan(basePackageClasses = User.class)
    @EnableJpaRepositories(basePackageClasses = UserRepository.class)
    @Import(MfaConfiguration.class)
    static class TestConfig {
        @Bean
        MutableClock clock() {
            return new MutableClock(Instant.parse("2026-12-21T10:00:00Z"));
        }
    }

    /** Clock whose time the test sets. */
    static final class MutableClock extends Clock {
        private Instant now;

        MutableClock(final Instant now) {
            this.now = now;
        }

        void advance(final Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(final ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    @Autowired MfaService mfaService;
    @Autowired UserRepository userRepository;
    @Autowired UserMfaRepository userMfaRepository;
    @Autowired UserMfaRecoveryCodeRepository recoveryCodeRepository;
    @Autowired MfaSecretCipher cipher;
    @Autowired MutableClock clock;
    @Autowired TransactionTemplate transactionTemplate;

    private String username;
    private Long userId;

    @BeforeEach
    void createUser() {
        username = "mfa-" + UUID.randomUUID();
        User user = new User();
        user.setUsername(username);
        user.setPassword("{noop}unused");
        userId = userRepository.save(user).getId();
        clock.advance(Duration.ofMinutes(5));
    }

    private String codeFor(final String base32Secret, final Duration offset) {
        return Totp.generate(
                Base32.decode(base32Secret), Totp.step(clock.instant().plus(offset)), Totp.DIGITS);
    }

    private String currentCode(final String base32Secret) {
        return codeFor(base32Secret, Duration.ZERO);
    }

    private void nextStep() {
        clock.advance(Duration.ofSeconds(Totp.PERIOD_SECONDS));
    }

    private String wrongCode(final String base32Secret) {
        String current = currentCode(base32Secret);
        for (int i = 0; ; i++) {
            String candidate = String.format("%06d", i);
            if (!candidate.equals(current)
                    && !candidate.equals(codeFor(base32Secret, Duration.ofSeconds(-30)))
                    && !candidate.equals(codeFor(base32Secret, Duration.ofSeconds(30)))) {
                return candidate;
            }
        }
    }

    /** Runs setup and enable; returns the secret and, after it, the recovery codes. */
    private EnabledMfa enableMfa() {
        MfaSetup setup = mfaService.startSetup(username);
        List<String> codes = mfaService.enable(username, currentCode(setup.secret()));
        nextStep();
        return new EnabledMfa(setup.secret(), codes);
    }

    private record EnabledMfa(String secret, List<String> recoveryCodes) {}

    @Test
    void lostEncryptionKey_neverLetsAnyCodeThrough() {
        EnabledMfa enabled = enableMfa();
        byte[] otherKey = new byte[32];
        otherKey[0] = 1;
        MfaServiceImpl withOtherKey =
                new MfaServiceImpl(
                        userRepository,
                        userMfaRepository,
                        recoveryCodeRepository,
                        new MfaSecretCipher(otherKey, new java.security.SecureRandom()),
                        "Albedo Test",
                        clock,
                        new java.security.SecureRandom());

        // The TOTP secret cannot be decrypted: the check fails closed with an error.
        assertThatThrownBy(
                        () ->
                                transactionTemplate.execute(
                                        status ->
                                                withOtherKey.verify(
                                                        username, currentCode(enabled.secret()))))
                .hasRootCauseInstanceOf(java.security.GeneralSecurityException.class);
        // Recovery codes are keyed with a key derived from the lost key, so none matches.
        Boolean recoveryAccepted =
                transactionTemplate.execute(
                        status -> withOtherKey.verify(username, enabled.recoveryCodes().get(0)));
        assertThat(recoveryAccepted).isFalse();
    }

    @Test
    void lockQuery_runsInATransaction() {
        mfaService.startSetup(username);

        UserMfa locked =
                transactionTemplate.execute(
                        status -> userMfaRepository.findByUserIdForUpdate(userId).orElseThrow());

        assertThat(locked.getUserId()).isEqualTo(userId);
        assertThat(locked.isEnabled()).isFalse();
        assertThat(locked.getCreatedTime()).isNotNull();
    }

    @Test
    void newAccount_hasNoMfa() {
        assertThat(mfaService.isEnabled(username)).isFalse();
        assertThat(mfaService.status(username)).isEqualTo(new MfaStatus(false, null, 0));
        assertThat(mfaService.verify(username, "123456")).isFalse();
    }

    @Test
    void startSetup_storesAnEncryptedPendingSecretAndBuildsTheUri() {
        MfaSetup setup = mfaService.startSetup(username);

        assertThat(setup.secret()).matches("[A-Z2-7]{32}");
        assertThat(setup.otpauthUri())
                .isEqualTo(
                        "otpauth://totp/Albedo%20Test:"
                                + username
                                + "?secret="
                                + setup.secret()
                                + "&issuer=Albedo%20Test&algorithm=SHA1&digits=6&period=30");
        UserMfa stored = userMfaRepository.findById(userId).orElseThrow();
        assertThat(stored.getPendingSecret()).doesNotContain(setup.secret());
        assertThat(cipher.decrypt(stored.getPendingSecret(), userId))
                .isEqualTo(Base32.decode(setup.secret()));
        assertThat(stored.getSecret()).isNull();
        assertThat(mfaService.isEnabled(username)).isFalse();
    }

    @Test
    void startSetup_againReplacesThePendingSecret() {
        MfaSetup first = mfaService.startSetup(username);
        MfaSetup second = mfaService.startSetup(username);

        assertThat(second.secret()).isNotEqualTo(first.secret());
        assertThatThrownBy(() -> mfaService.enable(username, currentCode(first.secret())))
                .isInstanceOf(BadRequestException.class);
        assertThat(mfaService.enable(username, currentCode(second.secret()))).hasSize(10);
    }

    @Test
    void enable_activatesMfaAndReturnsRecoveryCodes() {
        MfaSetup setup = mfaService.startSetup(username);

        List<String> codes = mfaService.enable(username, " " + currentCode(setup.secret()) + " ");

        assertThat(codes).hasSize(10).allMatch(code -> code.matches("[a-z2-7]{5}-[a-z2-7]{5}"));
        assertThat(mfaService.isEnabled(username)).isTrue();
        assertThat(mfaService.status(username)).isEqualTo(new MfaStatus(true, clock.instant(), 10));
        UserMfa stored = userMfaRepository.findById(userId).orElseThrow();
        assertThat(stored.getPendingSecret()).isNull();
        assertThat(stored.getLastUsedStep()).isEqualTo(Totp.step(clock.instant()));
        assertThat(recoveryCodeRepository.countByUserIdAndUsedAtIsNull(userId)).isEqualTo(10);
    }

    @Test
    void enable_rejectsWrongCodesAndMissingSetup() {
        assertThatThrownBy(() -> mfaService.enable(username, "123456"))
                .isInstanceOf(ConflictException.class);

        MfaSetup setup = mfaService.startSetup(username);
        assertThatThrownBy(() -> mfaService.enable(username, wrongCode(setup.secret())))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> mfaService.enable(username, "abc"))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> mfaService.enable(username, null))
                .isInstanceOf(BadRequestException.class);
        assertThat(mfaService.isEnabled(username)).isFalse();
    }

    @Test
    void setupAndEnable_conflictOnceEnabled() {
        EnabledMfa mfa = enableMfa();

        assertThatThrownBy(() -> mfaService.startSetup(username))
                .isInstanceOf(ConflictException.class);
        assertThatThrownBy(() -> mfaService.enable(username, currentCode(mfa.secret())))
                .isInstanceOf(ConflictException.class);
    }

    @Test
    void verify_acceptsTotpOnceAndRejectsReplay() {
        EnabledMfa mfa = enableMfa();
        String code = currentCode(mfa.secret());

        assertThat(mfaService.verify(username, code)).isTrue();
        assertThat(mfaService.verify(username, code)).isFalse();
        assertThat(mfaService.verify(username, wrongCode(mfa.secret()))).isFalse();

        nextStep();
        assertThat(mfaService.verify(username, currentCode(mfa.secret()))).isTrue();
    }

    @Test
    void verify_rejectsTheCodeUsedToEnable() {
        MfaSetup setup = mfaService.startSetup(username);
        String code = currentCode(setup.secret());
        mfaService.enable(username, code);

        assertThat(mfaService.verify(username, code)).isFalse();
    }

    @Test
    void verify_acceptsEachRecoveryCodeOnce() {
        EnabledMfa mfa = enableMfa();
        String recoveryCode = mfa.recoveryCodes().get(3);

        assertThat(
                        mfaService.verify(
                                username, recoveryCode.toUpperCase(Locale.ROOT).replace("-", " ")))
                .isTrue();
        assertThat(mfaService.verify(username, recoveryCode)).isFalse();
        assertThat(mfaService.status(username).recoveryCodesRemaining()).isEqualTo(9);
        assertThat(mfaService.verify(username, "aaaaa-aaaaa")).isFalse();
    }

    @Test
    void verify_returnsFalseForUnknownAccountsAndBadInput() {
        assertThat(mfaService.verify("no-such-user", "123456")).isFalse();
        assertThat(mfaService.verify(null, "123456")).isFalse();
        assertThat(mfaService.isEnabled("no-such-user")).isFalse();
        enableMfa();
        assertThat(mfaService.verify(username, null)).isFalse();
        assertThat(mfaService.verify(username, "")).isFalse();
    }

    @Test
    void regenerateRecoveryCodes_replacesAllCodesAndNeedsTotp() {
        EnabledMfa mfa = enableMfa();
        String oldCode = mfa.recoveryCodes().get(0);

        assertThatThrownBy(() -> mfaService.regenerateRecoveryCodes(username, oldCode))
                .isInstanceOf(BadRequestException.class);
        List<String> fresh =
                mfaService.regenerateRecoveryCodes(username, currentCode(mfa.secret()));

        assertThat(fresh).hasSize(10).doesNotContainAnyElementsOf(mfa.recoveryCodes());
        assertThat(mfaService.status(username).recoveryCodesRemaining()).isEqualTo(10);
        assertThat(mfaService.verify(username, oldCode)).isFalse();
        assertThat(mfaService.verify(username, fresh.get(0))).isTrue();
    }

    @Test
    void regenerateRecoveryCodes_conflictsWithoutMfa() {
        assertThatThrownBy(() -> mfaService.regenerateRecoveryCodes(username, "123456"))
                .isInstanceOf(ConflictException.class);
    }

    @Test
    void disable_withTotpRemovesEverything() {
        EnabledMfa mfa = enableMfa();

        assertThatThrownBy(() -> mfaService.disable(username, wrongCode(mfa.secret())))
                .isInstanceOf(BadRequestException.class);
        mfaService.disable(username, currentCode(mfa.secret()));

        assertThat(mfaService.isEnabled(username)).isFalse();
        assertThat(userMfaRepository.findById(userId)).isEmpty();
        assertThat(recoveryCodeRepository.countByUserIdAndUsedAtIsNull(userId)).isZero();
        assertThatThrownBy(() -> mfaService.disable(username, currentCode(mfa.secret())))
                .isInstanceOf(ConflictException.class);
    }

    @Test
    void disable_acceptsARecoveryCode() {
        EnabledMfa mfa = enableMfa();

        mfaService.disable(username, mfa.recoveryCodes().get(9));

        assertThat(mfaService.isEnabled(username)).isFalse();
    }

    @Test
    void enableAgain_afterDisableStartsFresh() {
        EnabledMfa mfa = enableMfa();
        mfaService.disable(username, currentCode(mfa.secret()));
        nextStep();

        EnabledMfa again = enableMfa();

        assertThat(again.secret()).isNotEqualTo(mfa.secret());
        assertThat(mfaService.status(username).recoveryCodesRemaining()).isEqualTo(10);
    }

    @Test
    void reset_removesMfaAndIsANoOpWithout() {
        assertThat(mfaService.reset(username)).isFalse();
        enableMfa();

        assertThat(mfaService.reset(username)).isTrue();

        assertThat(mfaService.isEnabled(username)).isFalse();
        assertThat(userMfaRepository.findById(userId)).isEmpty();
        assertThat(recoveryCodeRepository.countByUserIdAndUsedAtIsNull(userId)).isZero();
    }

    @Test
    void reset_ofAPendingSetup_removesItAndReportsIt() {
        mfaService.startSetup(username);

        assertThat(mfaService.reset(username)).isTrue();

        assertThat(userMfaRepository.findById(userId)).isEmpty();
        assertThat(mfaService.reset(username)).isFalse();
    }

    /**
     * Two first-time setups of one account: the second starts while the first has inserted the
     * {@code user_mfa} row but not committed it. It waits for the first and then replaces its
     * pending secret instead of failing on the primary key.
     */
    @Test
    void concurrentFirstSetups_bothSucceedAndTheLastOneWins() throws Exception {
        CountDownLatch firstInserted = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Future<MfaSetup> first =
                    executor.submit(
                            () ->
                                    transactionTemplate.execute(
                                            status -> {
                                                MfaSetup setup = mfaService.startSetup(username);
                                                userMfaRepository.flush();
                                                firstInserted.countDown();
                                                sleep(300);
                                                return setup;
                                            }));
            assertThat(firstInserted.await(10, TimeUnit.SECONDS)).isTrue();
            Future<MfaSetup> second = executor.submit(() -> mfaService.startSetup(username));

            MfaSetup firstSetup = first.get(30, TimeUnit.SECONDS);
            MfaSetup secondSetup = second.get(30, TimeUnit.SECONDS);

            assertThat(secondSetup.secret()).isNotEqualTo(firstSetup.secret());
            UserMfa stored = userMfaRepository.findById(userId).orElseThrow();
            assertThat(Base32.encode(cipher.decrypt(stored.getPendingSecret(), userId)))
                    .isEqualTo(secondSetup.secret());
            mfaService.enable(username, currentCode(secondSetup.secret()));
            assertThat(mfaService.isEnabled(username)).isTrue();
        } finally {
            executor.shutdownNow();
        }
    }

    private static void sleep(final long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    @Test
    void unknownAccount_throwsNotFound() {
        String unknown = "no-such-user";

        assertThatThrownBy(() -> mfaService.status(unknown)).isInstanceOf(NotFoundException.class);
        assertThatThrownBy(() -> mfaService.startSetup(unknown))
                .isInstanceOf(NotFoundException.class);
        assertThatThrownBy(() -> mfaService.enable(unknown, "123456"))
                .isInstanceOf(NotFoundException.class);
        assertThatThrownBy(() -> mfaService.disable(unknown, "123456"))
                .isInstanceOf(NotFoundException.class);
        assertThatThrownBy(() -> mfaService.regenerateRecoveryCodes(unknown, "123456"))
                .isInstanceOf(NotFoundException.class);
        assertThatThrownBy(() -> mfaService.reset(unknown)).isInstanceOf(NotFoundException.class);
    }
}

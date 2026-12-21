package com.akbo.auth.api.mfa;

import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.entity.UserMfa;
import com.akbo.auth.dao.entity.UserMfaRecoveryCode;
import com.akbo.auth.dao.repository.UserMfaRecoveryCodeRepository;
import com.akbo.auth.dao.repository.UserMfaRepository;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.exception.BadRequestException;
import com.akbo.auth.exception.ConflictException;
import com.akbo.auth.exception.NotFoundException;
import org.springframework.transaction.annotation.Transactional;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

/**
 * {@link MfaService} backed by the {@code user_mfa} and {@code user_mfa_recovery_codes} tables.
 * Every change to an account's MFA state locks its {@code user_mfa} row, so two requests cannot
 * accept the same TOTP step or consume the same recovery code. Starting a setup and resetting lock
 * the account row first (always before the {@code user_mfa} row), as the {@code user_mfa} row may
 * not exist yet.
 */
public class MfaServiceImpl implements MfaService {

    static final int SECRET_BYTES = 20;

    private static final String ACCOUNT_NOT_FOUND = "Account was not found.";
    private static final String ALREADY_ENABLED = "Two-factor authentication is already enabled.";
    private static final String NOT_ENABLED = "Two-factor authentication is not enabled.";
    private static final String NO_PENDING_SETUP =
            "Two-factor authentication setup has not been started.";
    private static final String INVALID_CODE = "The verification code is not valid.";

    private final UserRepository userRepository;
    private final UserMfaRepository userMfaRepository;
    private final UserMfaRecoveryCodeRepository recoveryCodeRepository;
    private final MfaSecretCipher cipher;
    private final String issuer;
    private final Clock clock;
    private final SecureRandom random;

    public MfaServiceImpl(
            final UserRepository userRepository,
            final UserMfaRepository userMfaRepository,
            final UserMfaRecoveryCodeRepository recoveryCodeRepository,
            final MfaSecretCipher cipher,
            final String issuer,
            final Clock clock,
            final SecureRandom random) {
        this.userRepository = userRepository;
        this.userMfaRepository = userMfaRepository;
        this.recoveryCodeRepository = recoveryCodeRepository;
        this.cipher = cipher;
        this.issuer = issuer;
        this.clock = clock;
        this.random = random;
    }

    @Override
    @Transactional(readOnly = true)
    public boolean isEnabled(final String username) {
        return findUserId(username)
                .flatMap(userMfaRepository::findById)
                .map(UserMfa::isEnabled)
                .orElse(false);
    }

    @Override
    @Transactional(readOnly = true)
    public MfaStatus status(final String username) {
        Long userId = requireUserId(username);
        return userMfaRepository
                .findById(userId)
                .filter(UserMfa::isEnabled)
                .map(
                        mfa ->
                                new MfaStatus(
                                        true,
                                        mfa.getEnabledAt(),
                                        (int)
                                                recoveryCodeRepository.countByUserIdAndUsedAtIsNull(
                                                        userId)))
                .orElseGet(() -> new MfaStatus(false, null, 0));
    }

    @Override
    @Transactional
    public MfaSetup startSetup(final String username) {
        // The account row lock serialises setups of one account: without it two first-time setups
        // would both find no user_mfa row and the second insert would fail on the primary key
        Long userId = lockUserId(username);
        UserMfa mfa =
                userMfaRepository
                        .findByUserIdForUpdate(userId)
                        .orElseGet(() -> new UserMfa(userId));
        if (mfa.isEnabled()) {
            throw new ConflictException(ALREADY_ENABLED);
        }
        byte[] secret = new byte[SECRET_BYTES];
        random.nextBytes(secret);
        mfa.setPendingSecret(cipher.encrypt(secret, userId));
        userMfaRepository.save(mfa);
        String encoded = Base32.encode(secret);
        return new MfaSetup(encoded, otpauthUri(username, encoded));
    }

    @Override
    @Transactional
    public List<String> enable(final String username, final String code) {
        Long userId = requireUserId(username);
        UserMfa mfa =
                userMfaRepository
                        .findByUserIdForUpdate(userId)
                        .orElseThrow(() -> new ConflictException(NO_PENDING_SETUP));
        if (mfa.isEnabled()) {
            throw new ConflictException(ALREADY_ENABLED);
        }
        if (mfa.getPendingSecret() == null) {
            throw new ConflictException(NO_PENDING_SETUP);
        }
        OptionalLong step =
                Totp.match(
                        cipher.decrypt(mfa.getPendingSecret(), userId),
                        Totp.normalise(code),
                        currentStep(),
                        null);
        if (step.isEmpty()) {
            throw new BadRequestException(INVALID_CODE);
        }
        mfa.setSecret(mfa.getPendingSecret());
        mfa.setPendingSecret(null);
        mfa.setEnabled(true);
        mfa.setEnabledAt(clock.instant());
        mfa.setLastUsedStep(step.getAsLong());
        userMfaRepository.save(mfa);
        return replaceRecoveryCodes(userId);
    }

    @Override
    @Transactional
    public void disable(final String username, final String code) {
        Long userId = requireUserId(username);
        UserMfa mfa = lockEnabled(userId);
        if (!checkCode(mfa, code, true)) {
            throw new BadRequestException(INVALID_CODE);
        }
        recoveryCodeRepository.deleteAllByUserId(userId);
        userMfaRepository.delete(mfa);
    }

    @Override
    @Transactional
    public List<String> regenerateRecoveryCodes(final String username, final String totpCode) {
        Long userId = requireUserId(username);
        UserMfa mfa = lockEnabled(userId);
        if (!checkCode(mfa, totpCode, false)) {
            throw new BadRequestException(INVALID_CODE);
        }
        return replaceRecoveryCodes(userId);
    }

    @Override
    @Transactional
    public boolean verify(final String username, final String code) {
        return findUserId(username)
                .flatMap(userMfaRepository::findByUserIdForUpdate)
                .filter(UserMfa::isEnabled)
                .map(mfa -> checkCode(mfa, code, true))
                .orElse(false);
    }

    @Override
    @Transactional
    public boolean reset(final String username) {
        Long userId = lockUserId(username);
        Optional<UserMfa> mfa = userMfaRepository.findByUserIdForUpdate(userId);
        recoveryCodeRepository.deleteAllByUserId(userId);
        mfa.ifPresent(userMfaRepository::delete);
        return mfa.map(state -> state.isEnabled() || state.getPendingSecret() != null)
                .orElse(false);
    }

    /**
     * Checks a TOTP code against the active secret (recording its step) or, when {@code
     * allowRecoveryCode} is set, an unused recovery code (consuming it). {@code mfa} must be locked
     * and enabled.
     */
    private boolean checkCode(
            final UserMfa mfa, final String code, final boolean allowRecoveryCode) {
        String totp = Totp.normalise(code);
        if (totp != null) {
            OptionalLong step =
                    Totp.match(
                            cipher.decrypt(mfa.getSecret(), mfa.getUserId()),
                            totp,
                            currentStep(),
                            mfa.getLastUsedStep());
            if (step.isEmpty()) {
                return false;
            }
            mfa.setLastUsedStep(step.getAsLong());
            userMfaRepository.save(mfa);
            return true;
        }
        String recovery = allowRecoveryCode ? RecoveryCodes.normalise(code) : null;
        if (recovery == null) {
            return false;
        }
        Optional<UserMfaRecoveryCode> stored =
                recoveryCodeRepository.findFirstByUserIdAndCodeHashAndUsedAtIsNull(
                        mfa.getUserId(), cipher.hashRecoveryCode(recovery, mfa.getUserId()));
        stored.ifPresent(
                recoveryCode -> {
                    recoveryCode.setUsedAt(clock.instant());
                    recoveryCodeRepository.save(recoveryCode);
                });
        return stored.isPresent();
    }

    private List<String> replaceRecoveryCodes(final Long userId) {
        recoveryCodeRepository.deleteAllByUserId(userId);
        List<String> codes = RecoveryCodes.generate(random);
        recoveryCodeRepository.saveAll(
                codes.stream()
                        .map(
                                code ->
                                        new UserMfaRecoveryCode(
                                                userId,
                                                cipher.hashRecoveryCode(
                                                        RecoveryCodes.normalise(code), userId)))
                        .toList());
        return codes;
    }

    private UserMfa lockEnabled(final Long userId) {
        return userMfaRepository
                .findByUserIdForUpdate(userId)
                .filter(UserMfa::isEnabled)
                .orElseThrow(() -> new ConflictException(NOT_ENABLED));
    }

    private long currentStep() {
        return Totp.step(clock.instant());
    }

    private Optional<Long> findUserId(final String username) {
        if (username == null) {
            return Optional.empty();
        }
        return userRepository.findByUsername(username).map(User::getId);
    }

    /** The account id, after locking the account row until the transaction ends. */
    private Long lockUserId(final String username) {
        if (username == null) {
            throw new NotFoundException(ACCOUNT_NOT_FOUND);
        }
        return userRepository
                .findByUsernameForUpdate(username)
                .map(User::getId)
                .orElseThrow(() -> new NotFoundException(ACCOUNT_NOT_FOUND));
    }

    private Long requireUserId(final String username) {
        return findUserId(username).orElseThrow(() -> new NotFoundException(ACCOUNT_NOT_FOUND));
    }

    private String otpauthUri(final String username, final String secret) {
        String encodedIssuer = encode(issuer);
        return "otpauth://totp/"
                + encodedIssuer
                + ":"
                + encode(username)
                + "?secret="
                + secret
                + "&issuer="
                + encodedIssuer
                + "&algorithm=SHA1&digits="
                + Totp.DIGITS
                + "&period="
                + Totp.PERIOD_SECONDS;
    }

    private static String encode(final String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }
}

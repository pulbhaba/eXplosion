package com.akbo.auth.api.service.impl;

import com.akbo.auth.api.mfa.MfaService;
import com.akbo.auth.api.mfa.MfaSetup;
import com.akbo.auth.api.mfa.MfaStatus;
import com.akbo.auth.api.security.mfa.MfaCodeVerifier;
import com.akbo.auth.api.service.MfaAccountService;
import com.akbo.auth.dto.MfaCodeRequestDto;
import com.akbo.auth.dto.MfaPasswordCodeRequestDto;
import com.akbo.auth.dto.MfaRecoveryCodesDto;
import com.akbo.auth.dto.MfaSetupDto;
import com.akbo.auth.dto.MfaSetupRequestDto;
import com.akbo.auth.dto.MfaStatusDto;
import com.akbo.auth.exception.BadRequestException;
import com.akbo.auth.exception.ForbiddenException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Lazy;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * Not transactional on purpose, like the password change: the current password is checked through
 * the authentication manager, whose failure event records a failed sign-in in its own transaction.
 * A wrong code in disable and recovery-codes is recorded the same way, so it counts toward the
 * account lockout; a locked account is refused at the password check.
 */
@Slf4j
@Service
public class MfaAccountServiceImpl implements MfaAccountService {

    /** Same answer as the password change for a wrong current password. */
    private static final String WRONG_CURRENT_PASSWORD = "Current password is incorrect.";

    private static final String ACCOUNT_CANNOT_CHANGE =
            "The account cannot change two-factor authentication right now.";

    private static final String INVALID_CODE = "The verification code is not valid.";

    /** Longest code accepted before it reaches the check; real codes are far shorter. */
    private static final int MAX_CODE_LENGTH = 64;

    private final MfaService mfaService;
    private final AuthenticationManager authenticationManager;
    private final CredentialRevocation credentialRevocation;
    private final MfaCodeVerifier mfaCodeVerifier;

    public MfaAccountServiceImpl(
            final MfaService mfaService,
            @Lazy final AuthenticationManager authenticationManager,
            final CredentialRevocation credentialRevocation,
            final MfaCodeVerifier mfaCodeVerifier) {
        this.mfaService = mfaService;
        this.authenticationManager = authenticationManager;
        this.credentialRevocation = credentialRevocation;
        this.mfaCodeVerifier = mfaCodeVerifier;
    }

    @Override
    public MfaStatusDto status(final String username) {
        final MfaStatus status = mfaService.status(username);
        final MfaStatusDto dto = new MfaStatusDto();
        dto.setEnabled(status.enabled());
        dto.setEnabledAt(status.enabledAt());
        dto.setRecoveryCodesRemaining(status.recoveryCodesRemaining());
        return dto;
    }

    @Override
    public MfaSetupDto startSetup(final String username, final MfaSetupRequestDto request) {
        verifyCurrentPassword(
                username, requirePassword(request == null ? null : request.getCurrentPassword()));
        final MfaSetup setup = mfaService.startSetup(username);
        log.info("Account self-service: user={} action=mfa-setup", username);
        final MfaSetupDto dto = new MfaSetupDto();
        dto.setSecret(setup.secret());
        dto.setOtpauthUri(setup.otpauthUri());
        return dto;
    }

    @Override
    public MfaRecoveryCodesDto enable(final String username, final MfaCodeRequestDto request) {
        final String code = requireCode(request == null ? null : request.getCode());
        // One transaction: a wrong code throws before anything is revoked, and a failed revocation
        // rolls the enable back, so MFA is never on with codes the user did not see
        final CredentialRevocation.Outcome<List<String>> outcome =
                credentialRevocation.changeThenRevoke(
                        username, () -> mfaService.enable(username, code));
        log.info(
                "Account self-service: user={} action=mfa-enable revokedAuthorizations={}"
                        + " expiredSessions={}",
                username,
                outcome.result().revokedAuthorizations(),
                outcome.result().expiredSessions());
        return recoveryCodes(outcome.value());
    }

    @Override
    public void disable(final String username, final MfaPasswordCodeRequestDto request) {
        final String code = checkPasswordThenCode(username, request);
        try {
            mfaService.disable(username, code);
        } catch (BadRequestException ex) {
            mfaCodeVerifier.recordFailure(username);
            throw ex;
        }
        log.info("Account self-service: user={} action=mfa-disable", username);
    }

    @Override
    public MfaRecoveryCodesDto regenerateRecoveryCodes(
            final String username, final MfaPasswordCodeRequestDto request) {
        final String code = checkPasswordThenCode(username, request);
        final List<String> codes;
        try {
            codes = mfaService.regenerateRecoveryCodes(username, code);
        } catch (BadRequestException ex) {
            mfaCodeVerifier.recordFailure(username);
            throw ex;
        }
        log.info("Account self-service: user={} action=mfa-recovery-codes", username);
        return recoveryCodes(codes);
    }

    private String checkPasswordThenCode(
            final String username, final MfaPasswordCodeRequestDto request) {
        if (request == null) {
            throw new BadRequestException("currentPassword is required.");
        }
        final String code = requireCode(request.getCode());
        verifyCurrentPassword(username, requirePassword(request.getCurrentPassword()));
        return code;
    }

    private static String requirePassword(final String currentPassword) {
        if (currentPassword == null || currentPassword.isEmpty()) {
            throw new BadRequestException("currentPassword is required.");
        }
        return currentPassword;
    }

    /** Always checks the password; the presence check happens before, in the caller. */
    private void verifyCurrentPassword(final String username, final String currentPassword) {
        try {
            authenticationManager.authenticate(
                    UsernamePasswordAuthenticationToken.unauthenticated(username, currentPassword));
        } catch (BadCredentialsException ex) {
            throw new ForbiddenException(WRONG_CURRENT_PASSWORD);
        } catch (AuthenticationException ex) {
            // Locked, disabled or expired: the account cannot sign in, so it cannot change this
            throw new ForbiddenException(ACCOUNT_CANNOT_CHANGE);
        }
    }

    private static String requireCode(final String code) {
        if (code == null || code.isBlank()) {
            throw new BadRequestException("code is required.");
        }
        if (code.length() > MAX_CODE_LENGTH) {
            throw new BadRequestException(INVALID_CODE);
        }
        return code;
    }

    private static MfaRecoveryCodesDto recoveryCodes(final List<String> codes) {
        final MfaRecoveryCodesDto dto = new MfaRecoveryCodesDto();
        dto.setRecoveryCodes(List.copyOf(codes));
        return dto;
    }
}

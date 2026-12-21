package com.akbo.auth.api.controller;

import com.akbo.auth.api.service.MfaAccountService;
import com.akbo.auth.dto.MfaCodeRequestDto;
import com.akbo.auth.dto.MfaPasswordCodeRequestDto;
import com.akbo.auth.dto.MfaRecoveryCodesDto;
import com.akbo.auth.dto.MfaSetupDto;
import com.akbo.auth.dto.MfaSetupRequestDto;
import com.akbo.auth.dto.MfaStatusDto;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Two-factor authentication (TOTP) of the signed-in account. Responses that carry a secret or
 * recovery codes are marked {@code Cache-Control: no-store}.
 */
@RestController
@RequestMapping("user/me/mfa")
@RequiredArgsConstructor
public class MfaController {

    private final MfaAccountService mfaAccountService;

    @GetMapping
    public ResponseEntity<MfaStatusDto> status(final Authentication authentication) {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(mfaAccountService.status(authentication.getName()));
    }

    /** Starts a setup after checking the current password; replaces an older pending setup. */
    @PostMapping("setup")
    public ResponseEntity<MfaSetupDto> setup(
            final Authentication authentication, @RequestBody final MfaSetupRequestDto request) {
        return noStore(mfaAccountService.startSetup(authentication.getName(), request));
    }

    /** Enables MFA with a code from the pending setup and signs out every other session. */
    @PostMapping("enable")
    public ResponseEntity<MfaRecoveryCodesDto> enable(
            final Authentication authentication, @RequestBody final MfaCodeRequestDto request) {
        return noStore(mfaAccountService.enable(authentication.getName(), request));
    }

    /** Disables MFA after checking the current password and a TOTP or recovery code. */
    @PostMapping("disable")
    public ResponseEntity<Void> disable(
            final Authentication authentication,
            @RequestBody final MfaPasswordCodeRequestDto request) {
        mfaAccountService.disable(authentication.getName(), request);
        return ResponseEntity.noContent().build();
    }

    /** Replaces every recovery code after checking the current password and a TOTP code. */
    @PostMapping("recovery-codes")
    public ResponseEntity<MfaRecoveryCodesDto> regenerateRecoveryCodes(
            final Authentication authentication,
            @RequestBody final MfaPasswordCodeRequestDto request) {
        return noStore(
                mfaAccountService.regenerateRecoveryCodes(authentication.getName(), request));
    }

    private static <T> ResponseEntity<T> noStore(final T body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }
}

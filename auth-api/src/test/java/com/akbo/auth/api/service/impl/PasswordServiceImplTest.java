package com.akbo.auth.api.service.impl;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;
import com.akbo.auth.api.mfa.MfaService;
import com.akbo.auth.api.service.notification.PasswordResetNotificationService;
import com.akbo.auth.dao.entity.PasswordChangeRequest;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.PasswordResetRequestRepository;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.PasswordChangeDto;
import com.akbo.auth.exception.BadRequestException;
import com.akbo.auth.exception.UnauthorizedException;
import com.akbo.auth.util.PasswordTools;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.modelmapper.ModelMapper;
import org.springframework.core.task.TaskRejectedException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import javax.crypto.SecretKey;

@ExtendWith(MockitoExtension.class)
class PasswordServiceImplTest {

    @Mock private PasswordResetRequestRepository passwordResetRequestRepository;
    @Mock private UserRepository userRepository;
    @Mock private ModelMapper modelMapper;
    @Mock private PasswordEncoder passwordEncoder;
    @Mock private PasswordResetNotificationService passwordResetNotificationService;
    @Mock private CredentialRevocation credentialRevocation;
    @Mock private MfaService mfaService;

    private SecretKey symKey;

    private PasswordServiceImpl passwordService;

    @BeforeEach
    void setUp() {
        symKey = PasswordTools.getKeyFromPassword("test-password", "test-salt");
        passwordService =
                new PasswordServiceImpl(
                        passwordResetRequestRepository,
                        userRepository,
                        modelMapper,
                        passwordEncoder,
                        symKey,
                        passwordResetNotificationService,
                        credentialRevocation,
                        Runnable::run,
                        mfaService);
        org.springframework.test.util.ReflectionTestUtils.setField(
                passwordService, "tokenTtl", "PT15M");
    }

    @Test
    void requestPasswordChange_userExists() {
        User user = new User();
        user.setUsername("testuser");
        when(userRepository.findByUsername("testuser")).thenReturn(Optional.of(user));

        PasswordChangeRequest request = new PasswordChangeRequest();
        request.setId(100L);
        request.setRandomString("RANDOM123456789012");
        when(passwordResetRequestRepository.save(any(PasswordChangeRequest.class)))
                .thenReturn(request);

        passwordService.RequestPasswordChange("testuser");

        verify(passwordResetRequestRepository).save(any(PasswordChangeRequest.class));
        verify(passwordResetNotificationService).notify(eq(user), anyString());
    }

    @Test
    void requestPasswordChange_unknownUser_sendsNothing() {
        when(userRepository.findByUsername("nobody")).thenReturn(Optional.empty());

        passwordService.RequestPasswordChange("nobody");

        verifyNoInteractions(passwordResetRequestRepository, passwordResetNotificationService);
    }

    @Test
    void requestPasswordChange_failedDelivery_isNotTold() {
        when(userRepository.findByUsername("testuser")).thenReturn(Optional.of(new User()));
        when(passwordResetRequestRepository.save(any(PasswordChangeRequest.class)))
                .thenThrow(new IllegalStateException("down"));

        assertDoesNotThrow(() -> passwordService.RequestPasswordChange("testuser"));
    }

    @Test
    void requestPasswordChange_fullQueue_isNotTold() {
        PasswordServiceImpl busy =
                new PasswordServiceImpl(
                        passwordResetRequestRepository,
                        userRepository,
                        modelMapper,
                        passwordEncoder,
                        symKey,
                        passwordResetNotificationService,
                        credentialRevocation,
                        task -> {
                            throw new TaskRejectedException("full");
                        },
                        mfaService);

        assertDoesNotThrow(() -> busy.RequestPasswordChange("testuser"));
        verifyNoInteractions(userRepository);
    }

    @Test
    void changePassword_endsTheLockoutOfWrongPasswords() {
        User user = resetLockedAccount(LocalDateTime.now().plusMinutes(10), false);

        assertTrue(user.getAccountNonLocked());
        assertNull(user.getLockedUntil());
        assertEquals(0, user.getFailedLoginAttempts());
    }

    @Test
    void changePassword_keepsTheLockoutThatAlsoLimitsMfaCodes() {
        User user = resetLockedAccount(LocalDateTime.now().plusMinutes(10), true);

        assertFalse(user.getAccountNonLocked());
        assertEquals(5, user.getFailedLoginAttempts());
    }

    @Test
    void changePassword_keepsALockWithoutAnEnd() {
        assertFalse(resetLockedAccount(null, false).getAccountNonLocked());
    }

    private User resetLockedAccount(LocalDateTime lockedUntil, boolean mfa) {
        User user = new User();
        user.setUsername("testuser");
        user.setAccountNonLocked(false);
        user.setFailedLoginAttempts(5);
        user.setLockedUntil(lockedUntil);
        PasswordChangeRequest resetRequest = resetRequest(user, LocalDateTime.now());
        when(passwordResetRequestRepository.findOneByIdAndRandomStringNotExpired(
                        100L, RANDOM_STRING))
                .thenReturn(Optional.of(resetRequest));
        when(passwordResetRequestRepository.consumeIfUsable(
                        eq(100L), eq(RANDOM_STRING), any(LocalDateTime.class)))
                .thenReturn(1);
        when(passwordResetRequestRepository.findById(100L)).thenReturn(Optional.of(resetRequest));
        if (lockedUntil != null) {
            when(mfaService.isEnabled("testuser")).thenReturn(mfa);
        }
        runRevocationChange();
        passwordService.changePassword(requestDto(resetRequest));
        verify(userRepository).save(user);
        return user;
    }

    @Test
    void changePassword_success_savesPasswordInsideTheRevocation() {
        User user = new User();
        user.setUsername("testuser");
        PasswordChangeRequest resetRequest = resetRequest(user, LocalDateTime.now());
        PasswordChangeRequest otherOpen = resetRequest(user, LocalDateTime.now());
        otherOpen.setId(101L);
        PasswordChangeDto requestDto = requestDto(resetRequest);

        when(passwordResetRequestRepository.findOneByIdAndRandomStringNotExpired(
                        100L, RANDOM_STRING))
                .thenReturn(Optional.of(resetRequest));
        when(passwordResetRequestRepository.consumeIfUsable(
                        eq(100L), eq(RANDOM_STRING), any(LocalDateTime.class)))
                .thenReturn(1);
        when(passwordResetRequestRepository.findById(100L)).thenReturn(Optional.of(resetRequest));
        when(passwordResetRequestRepository.findByUserAndIdNot(user, 100L))
                .thenReturn(List.of(otherOpen));
        when(passwordEncoder.encode("NewPassword1!")).thenReturn("encodedNewPass");
        runRevocationChange();

        Map<String, String> result = passwordService.changePassword(requestDto);

        assertEquals("Password successfully changed.", result.get("message"));
        assertEquals("encodedNewPass", user.getPassword());
        assertTrue(otherOpen.getExpired());
        verify(credentialRevocation).replaceCredentials(eq("testuser"), any(Runnable.class));
        verify(userRepository).save(user);
        verify(passwordResetRequestRepository).save(otherOpen);
    }

    /**
     * The conditional update is the only check that counts once the transaction starts: when it
     * changes no row (another request consumed the token first), nothing else is changed. The real
     * concurrency is covered by PasswordResetRevocationIntegrationTest.
     */
    @Test
    void changePassword_tokenNoLongerConsumable_changesNothing() {
        User user = new User();
        user.setUsername("testuser");
        PasswordChangeRequest seen = resetRequest(user, LocalDateTime.now());

        when(passwordResetRequestRepository.findOneByIdAndRandomStringNotExpired(
                        100L, RANDOM_STRING))
                .thenReturn(Optional.of(seen));
        when(passwordResetRequestRepository.consumeIfUsable(
                        eq(100L), eq(RANDOM_STRING), any(LocalDateTime.class)))
                .thenReturn(0);
        runRevocationChange();

        assertThrows(
                UnauthorizedException.class,
                () -> passwordService.changePassword(requestDto(seen)));
        verifyNoInteractions(userRepository, passwordEncoder);
        verify(passwordResetRequestRepository, never()).findById(any());
    }

    @Test
    void changePassword_malformedKey_isUnauthorized() {
        PasswordChangeDto requestDto = new PasswordChangeDto();
        requestDto.setNewPassword("NewPassword1!");
        requestDto.setRequestKey("not-a-key");

        assertThrows(UnauthorizedException.class, () -> passwordService.changePassword(requestDto));
        requestDto.setRequestKey(
                PasswordTools.encrypt(PasswordTools.urlAlgorithm, "no-separator", symKey));
        assertThrows(UnauthorizedException.class, () -> passwordService.changePassword(requestDto));
        verifyNoInteractions(passwordResetRequestRepository, credentialRevocation);
    }

    private static final String RANDOM_STRING = "RANDOM123456789012";

    private PasswordChangeRequest resetRequest(User user, LocalDateTime createdTime) {
        PasswordChangeRequest resetRequest = new PasswordChangeRequest();
        resetRequest.setId(100L);
        resetRequest.setRandomString(RANDOM_STRING);
        resetRequest.setUser(user);
        resetRequest.setCreatedTime(createdTime);
        return resetRequest;
    }

    private PasswordChangeDto requestDto(PasswordChangeRequest resetRequest) {
        PasswordChangeDto requestDto = new PasswordChangeDto();
        requestDto.setNewPassword("NewPassword1!");
        requestDto.setRequestKey(
                PasswordTools.encrypt(
                        PasswordTools.urlAlgorithm,
                        resetRequest.getId() + "|" + resetRequest.getRandomString(),
                        symKey));
        return requestDto;
    }

    /** Lets the mocked revocation run the password change as the real one does. */
    private void runRevocationChange() {
        when(credentialRevocation.replaceCredentials(anyString(), any(Runnable.class)))
                .thenAnswer(
                        invocation -> {
                            invocation.<Runnable>getArgument(1).run();
                            return new CredentialRevocation.Result(0, 0);
                        });
    }

    @Test
    void changePassword_expired() {
        PasswordChangeDto requestDto = new PasswordChangeDto();
        requestDto.setNewPassword("NewPassword1!");

        String randomString = "RANDOM123456789012";
        Long requestId = 100L;
        String rawKey = requestId + "|" + randomString;
        String encryptedKey = PasswordTools.encrypt(PasswordTools.urlAlgorithm, rawKey, symKey);
        requestDto.setRequestKey(encryptedKey);

        PasswordChangeRequest resetRequest = new PasswordChangeRequest();
        resetRequest.setCreatedTime(LocalDateTime.now().minusMinutes(30));

        when(passwordResetRequestRepository.findOneByIdAndRandomStringNotExpired(
                        requestId, randomString))
                .thenReturn(Optional.of(resetRequest));

        assertThrows(UnauthorizedException.class, () -> passwordService.changePassword(requestDto));
        verifyNoInteractions(credentialRevocation);
    }

    @Test
    void changePassword_invalidRequest() {
        PasswordChangeDto requestDto = new PasswordChangeDto();
        requestDto.setNewPassword("NewPassword1!");
        requestDto.setRequestKey(
                PasswordTools.encrypt(PasswordTools.urlAlgorithm, "1|wrong", symKey));

        when(passwordResetRequestRepository.findOneByIdAndRandomStringNotExpired(1L, "wrong"))
                .thenReturn(Optional.empty());

        assertThrows(UnauthorizedException.class, () -> passwordService.changePassword(requestDto));
    }

    @Test
    void changePassword_weakPassword_isRejectedBeforeTokenLookup() {
        PasswordChangeDto requestDto = new PasswordChangeDto();
        requestDto.setNewPassword("weak");

        assertThrows(BadRequestException.class, () -> passwordService.changePassword(requestDto));
        verifyNoInteractions(passwordResetRequestRepository, userRepository, passwordEncoder);
    }
}

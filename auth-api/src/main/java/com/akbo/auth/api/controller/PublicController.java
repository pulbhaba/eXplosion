package com.akbo.auth.api.controller;

import com.akbo.auth.api.service.EmailVerificationService;
import com.akbo.auth.api.service.PasswordService;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dto.EmailVerificationDto;
import com.akbo.auth.dto.PasswordChangeDto;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.akbo.auth.exception.BadRequestException;
import com.akbo.auth.util.UsernamePolicy;
import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.web.bind.annotation.*;

import java.util.Map;
import java.util.Set;

@RequiredArgsConstructor
@RestController
@RequestMapping("public/")
public class PublicController {
    private final PasswordService passwordService;
    private final UserService userService;
    private final RegisteredClientRepository registeredClientRepository;
    private final EmailVerificationService emailVerificationService;

    @PostMapping("change-password/")
    public Map<String, String> changePassword(
            @RequestBody final PasswordChangeDto passwordChangeDto) {
        return passwordService.changePassword(passwordChangeDto);
    }

    @GetMapping("user/{username}/reset-password")
    public void requestPasswordReset(@PathVariable("username") final String username) {
        passwordService.RequestPasswordChange(username);
    }

    /**
     * Uses an email verification link: {@code {"token": "<token from the link>"}}. {@code 400} with
     * a message for an unknown, used or expired link, or one sent to an address the account no
     * longer has.
     */
    @PostMapping("email-verification")
    public Map<String, String> verifyEmail(@RequestBody final EmailVerificationDto request) {
        emailVerificationService.verify(request.getToken());
        return Map.of("message", "Email address verified.");
    }

    @PostMapping("user/register")
    public UserDto registerUser(@RequestBody final UserDto userDto) {
        // Format and reserved names ("me": /user/me always means the caller's own account).
        UsernamePolicy.validate(userDto.getUsername());
        // A token's subject is either a username or a client id, so the two must never collide.
        if (registeredClientRepository.findByClientId(userDto.getUsername()) != null) {
            throw new BadRequestException(UsernamePolicy.NOT_AVAILABLE_MESSAGE);
        }
        final UserDto registration = new UserDto();
        registration.setUsername(userDto.getUsername());
        registration.setPassword(userDto.getPassword());
        registration.setFirstName(userDto.getFirstName());
        registration.setLastName(userDto.getLastName());
        registration.setEmailAddress(userDto.getEmailAddress());
        registration.setDisplayName(userDto.getDisplayName());
        registration.setEnabled(true);
        registration.setRoles(Set.of(Role.ROLE_USER));
        return userService.registerUser(registration);
    }
}

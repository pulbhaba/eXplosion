package com.akbo.auth.api.controller;

import com.akbo.auth.api.service.PasswordService;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dto.PasswordChangeDto;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.akbo.auth.exception.BadRequestException;
import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.web.bind.annotation.*;

import java.util.Map;
import java.util.Set;

@RequiredArgsConstructor
@RestController
@RequestMapping("public/")
public class PublicController {
    private static final String RESERVED_USERNAME = "me";

    private final PasswordService passwordService;
    private final UserService userService;
    private final RegisteredClientRepository registeredClientRepository;

    @PostMapping("change-password/")
    public Map<String, String> changePassword(
            @RequestBody final PasswordChangeDto passwordChangeDto) {
        return passwordService.changePassword(passwordChangeDto);
    }

    @GetMapping("user/{username}/reset-password")
    public void requestPasswordReset(@PathVariable("username") final String username) {
        passwordService.RequestPasswordChange(username);
    }

    @PostMapping("user/register")
    public UserDto registerUser(@RequestBody final UserDto userDto) {
        // A token's subject is either a username or a client id, so the two must never collide.
        // "me" is reserved: /user/me always means the caller's own account.
        if (userDto.getUsername() != null
                && (RESERVED_USERNAME.equalsIgnoreCase(userDto.getUsername())
                        || registeredClientRepository.findByClientId(userDto.getUsername())
                                != null)) {
            throw new BadRequestException("This username is not available.");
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

package com.akbo.auth.api.controller;

import static org.springframework.http.ResponseEntity.ok;
import com.akbo.auth.api.service.RoleUpdateRequestService;
import com.akbo.auth.api.service.TokenLogoutService;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dto.LogoutRequestDto;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.RoleUpdateRequestCreateDto;
import com.akbo.auth.dto.RoleUpdateRequestDto;
import com.akbo.auth.dto.UserDto;
import com.akbo.auth.exception.ForbiddenException;
import com.akbo.auth.exception.NotFoundException;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("user/")
@RequiredArgsConstructor
public class UserController {

    private static final String ACCOUNT_ACCESS_DENIED =
            "Only the account itself or an administrator can read this account.";

    private static final String ACCOUNT_NOT_FOUND = "Account was not found.";

    private final UserService userService;
    private final TokenLogoutService tokenLogoutService;
    private final RoleUpdateRequestService roleUpdateRequestService;

    /**
     * Returns an account record to the account itself or to an administrator. The check runs before
     * the lookup, so other callers get the same answer whether or not the account exists.
     */
    @GetMapping("{username}")
    public ResponseEntity<UserDto> getUser(
            @PathVariable("username") final String username, final Authentication authentication) {
        if (!isSelf(authentication, username) && !isAdmin(authentication)) {
            throw new ForbiddenException(ACCOUNT_ACCESS_DENIED);
        }
        try {
            return ok(userService.getUser(username));
        } catch (UsernameNotFoundException e) {
            throw new NotFoundException(ACCOUNT_NOT_FOUND);
        }
    }

    @PostMapping("logout")
    public ResponseEntity<Void> logout(
            @AuthenticationPrincipal final Jwt jwt,
            @RequestBody(required = false) final LogoutRequestDto logoutRequest) {
        tokenLogoutService.logout(
                jwt, logoutRequest == null ? null : logoutRequest.getRefreshToken());
        return ResponseEntity.noContent().build();
    }

    @PostMapping("role-requests")
    public ResponseEntity<RoleUpdateRequestDto> requestRoleUpdate(
            final Authentication authentication,
            @RequestBody final RoleUpdateRequestCreateDto request) {
        return ok(roleUpdateRequestService.createRequest(authentication.getName(), request));
    }

    @GetMapping("role-requests/me")
    public ResponseEntity<List<RoleUpdateRequestDto>> listMyRoleUpdateRequests(
            final Authentication authentication) {
        return ok(roleUpdateRequestService.listRequestsForUser(authentication.getName()));
    }

    private static boolean isSelf(final Authentication authentication, final String username) {
        return authentication != null && authentication.getName().equals(username);
    }

    private static boolean isAdmin(final Authentication authentication) {
        return authentication != null
                && authentication.getAuthorities().stream()
                        .anyMatch(
                                authority ->
                                        Role.ROLE_ADMIN
                                                .getRoleName()
                                                .equals(authority.getAuthority()));
    }
}

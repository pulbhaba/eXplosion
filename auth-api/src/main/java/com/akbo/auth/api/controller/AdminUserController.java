package com.akbo.auth.api.controller;

import static org.springframework.http.ResponseEntity.ok;
import com.akbo.auth.api.service.AdminUserService;
import com.akbo.auth.dto.AdminUserDto;
import com.akbo.auth.dto.AdminUserPageDto;
import com.akbo.auth.exception.BadRequestException;
import com.fasterxml.jackson.databind.JsonNode;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Account administration. The security filter chain admits {@code ROLE_ADMIN} only. */
@RestController
@RequestMapping("admin/users")
@RequiredArgsConstructor
public class AdminUserController {

    private final AdminUserService adminUserService;

    @GetMapping
    public ResponseEntity<AdminUserPageDto> listUsers(
            @RequestParam(value = "query", required = false) final String query,
            @RequestParam(value = "role", required = false) final String role,
            @RequestParam(value = "enabled", required = false) final Boolean enabled,
            @RequestParam(value = "page", defaultValue = "0") final int page,
            @RequestParam(value = "size", defaultValue = "20") final int size) {
        return ok(adminUserService.listUsers(query, role, enabled, page, size));
    }

    @GetMapping("{username}")
    public ResponseEntity<AdminUserDto> getUser(@PathVariable("username") final String username) {
        return ok(adminUserService.getUser(username));
    }

    @PutMapping("{username}/roles/{role}")
    public ResponseEntity<AdminUserDto> grantRole(
            @PathVariable("username") final String username,
            @PathVariable("role") final String role,
            final Authentication authentication) {
        return ok(adminUserService.grantRole(authentication.getName(), username, role));
    }

    @DeleteMapping("{username}/roles/{role}")
    public ResponseEntity<AdminUserDto> revokeRole(
            @PathVariable("username") final String username,
            @PathVariable("role") final String role,
            final Authentication authentication) {
        return ok(adminUserService.revokeRole(authentication.getName(), username, role));
    }

    /** Removes the account's two-step sign-in, for a user who lost their authenticator. */
    @DeleteMapping("{username}/mfa")
    public ResponseEntity<AdminUserDto> resetMfa(
            @PathVariable("username") final String username, final Authentication authentication) {
        return ok(adminUserService.resetMfa(authentication.getName(), username));
    }

    @PutMapping("{username}/enabled")
    public ResponseEntity<AdminUserDto> setEnabled(
            @PathVariable("username") final String username,
            @RequestBody final JsonNode request,
            final Authentication authentication) {
        return ok(
                adminUserService.setEnabled(
                        authentication.getName(), username, requireEnabledFlag(request)));
    }

    /**
     * Reads {@code enabled} from the body, accepting a JSON boolean only. The body is read as a
     * tree because binding it to a {@code Boolean} would coerce strings and numbers, so {@code
     * "false"} or {@code 0} would disable an account.
     */
    private static boolean requireEnabledFlag(final JsonNode request) {
        final JsonNode enabled = request.isObject() ? request.get("enabled") : null;
        if (enabled == null || !enabled.isBoolean()) {
            throw new BadRequestException("enabled is required and must be true or false.");
        }
        return enabled.booleanValue();
    }
}

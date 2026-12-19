package com.akbo.auth.api.service;

import com.akbo.auth.dto.AdminUserDto;
import com.akbo.auth.dto.AdminUserPageDto;

/** Account administration available to {@code ROLE_ADMIN}. */
public interface AdminUserService {

    AdminUserPageDto listUsers(String query, String role, Boolean enabled, int page, int size);

    AdminUserDto getUser(String username);

    AdminUserDto grantRole(String adminUsername, String username, String role);

    AdminUserDto revokeRole(String adminUsername, String username, String role);

    AdminUserDto setEnabled(String adminUsername, String username, Boolean enabled);
}

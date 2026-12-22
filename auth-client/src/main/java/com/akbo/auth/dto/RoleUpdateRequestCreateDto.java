package com.akbo.auth.dto;

import lombok.Data;

@Data
public class RoleUpdateRequestCreateDto {
    private String requestedRole;
    private String evidence;
}

package com.akbo.auth.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/** One page of accounts; {@code page} is zero-based and {@code total} counts every match. */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class AdminUserPageDto {
    private List<AdminUserDto> items;
    private long total;
    private int page;
    private int size;
}

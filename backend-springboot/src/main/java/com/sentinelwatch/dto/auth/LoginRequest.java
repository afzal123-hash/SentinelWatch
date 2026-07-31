package com.sentinelwatch.dto.auth;

import jakarta.validation.constraints.NotBlank;

/**
 * Username/password login request.
 */
public record LoginRequest(
    @NotBlank(message = "Username is required") String username,
    @NotBlank(message = "Password is required") String password
) {
}

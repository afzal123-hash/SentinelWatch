package com.sentinelwatch.dto.auth;

import jakarta.validation.constraints.NotBlank;

/**
 * Refresh-token rotation request.
 */
public record RefreshTokenRequest(
    @NotBlank(message = "Refresh token is required") String refreshToken
) {
}

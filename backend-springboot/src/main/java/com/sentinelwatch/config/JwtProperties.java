package com.sentinelwatch.config;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

/**
 * JWT and security bootstrap settings.
 *
 * <p>All values are externalized through {@code application.yml} and can be
 * overridden with environment variables (see {@code SENTINELWATCH_*} in the
 * configuration file). The {@code jwtSecret} must be at least 32 bytes for
 * HS256; {@link com.sentinelwatch.security.JwtService} fails fast at startup
 * if it is too short.
 *
 * @param jwtSecret          HMAC signing secret (min 32 bytes)
 * @param accessTokenTtl     access token lifetime (default 15m)
 * @param refreshTokenTtl    refresh token lifetime (default 7d)
 * @param issuer             expected JWT issuer claim
 * @param seedAdminUsername  username of the bootstrap administrator
 * @param seedAdminPassword  password of the bootstrap administrator
 */
@Validated
@ConfigurationProperties(prefix = "sentinelwatch.security")
public record JwtProperties(
    @NotBlank String jwtSecret,
    @NotNull Duration accessTokenTtl,
    @NotNull Duration refreshTokenTtl,
    @NotBlank String issuer,
    @NotBlank String seedAdminUsername,
    @NotBlank String seedAdminPassword
) {
    public JwtProperties {
        if (accessTokenTtl == null) accessTokenTtl = Duration.ofMinutes(15);
        if (refreshTokenTtl == null) refreshTokenTtl = Duration.ofDays(7);
        if (issuer == null || issuer.isBlank()) issuer = "sentinelwatch";
    }
}

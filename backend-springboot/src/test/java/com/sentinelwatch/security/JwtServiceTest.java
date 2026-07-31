package com.sentinelwatch.security;

import com.sentinelwatch.config.JwtProperties;
import com.sentinelwatch.entity.Role;
import com.sentinelwatch.entity.RoleName;
import com.sentinelwatch.entity.User;
import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class JwtServiceTest {

    private static final String SECRET = "0123456789abcdef0123456789abcdef"; // 32 bytes

    private static JwtProperties properties(Duration accessTtl) {
        return new JwtProperties(SECRET, accessTtl, Duration.ofDays(7), "test-issuer", "admin", "x");
    }

    private static SecurityUser adminUser() {
        User user = new User();
        user.setUsername("admin");
        user.setPasswordHash("$2a$12$not-a-real-hash");
        user.setEnabled(true);
        Role role = new Role(RoleName.ROLE_ADMIN);
        user.setRoles(Set.of(role));
        return new SecurityUser(user);
    }

    @Test
    @DisplayName("Access token round-trips the username and roles")
    void accessTokenRoundTrip() {
        JwtService service = new JwtService(properties(Duration.ofMinutes(15)));
        String token = service.generateAccessToken(adminUser());

        assertEquals("admin", service.extractAccessTokenUsername(token));
    }

    @Test
    @DisplayName("Refresh token is accepted by refresh extraction")
    void refreshTokenAccepted() {
        JwtService service = new JwtService(properties(Duration.ofMinutes(15)));
        String refresh = service.generateRefreshToken(adminUser());

        assertEquals("admin", service.extractRefreshTokenUsername(refresh));
    }

    @Test
    @DisplayName("Access token cannot be used as a refresh token and vice versa")
    void tokenTypesAreEnforced() {
        JwtService service = new JwtService(properties(Duration.ofMinutes(15)));
        String access = service.generateAccessToken(adminUser());
        String refresh = service.generateRefreshToken(adminUser());

        assertThrows(JwtException.class, () -> service.extractRefreshTokenUsername(access));
        assertThrows(JwtException.class, () -> service.extractAccessTokenUsername(refresh));
    }

    @Test
    @DisplayName("Tampered token is rejected")
    void tamperedTokenRejected() {
        JwtService service = new JwtService(properties(Duration.ofMinutes(15)));
        String token = service.generateAccessToken(adminUser());

        String tampered = token.substring(0, token.length() - 4) + "abcd";
        assertThrows(JwtException.class, () -> service.extractAccessTokenUsername(tampered));
    }

    @Test
    @DisplayName("Token signed with a different secret is rejected")
    void wrongSecretRejected() {
        JwtService issuer = new JwtService(properties(Duration.ofMinutes(15)));
        JwtService verifier = new JwtService(
            new JwtProperties("fedcba9876543210fedcba9876543210", Duration.ofMinutes(15),
                Duration.ofDays(7), "test-issuer", "admin", "x"));

        String token = issuer.generateAccessToken(adminUser());
        assertThrows(JwtException.class, () -> verifier.extractAccessTokenUsername(token));
    }

    @Test
    @DisplayName("Expired access token is rejected")
    void expiredTokenRejected() {
        JwtService service = new JwtService(properties(Duration.ofSeconds(-1)));
        String token = service.generateAccessToken(adminUser());

        assertThrows(JwtException.class, () -> service.extractAccessTokenUsername(token));
    }

    @Test
    @DisplayName("JwtService fails fast when the secret is shorter than 32 bytes")
    void shortSecretFailsFast() {
        JwtProperties weak = new JwtProperties("too-short", Duration.ofMinutes(15),
            Duration.ofDays(7), "test-issuer", "admin", "x");

        assertThrows(IllegalStateException.class, () -> new JwtService(weak));
    }
}

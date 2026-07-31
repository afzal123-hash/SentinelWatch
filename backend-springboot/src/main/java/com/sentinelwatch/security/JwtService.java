package com.sentinelwatch.security;

import com.sentinelwatch.config.JwtProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Date;
import java.util.List;

/**
 * Centralized JWT issuance and validation (HS256 via JJWT).
 *
 * <p>Encapsulates all token concerns in one place so no other component
 * parses or constructs JWTs. Tokens carry the subject (username), the issuer
 * (verified on every parse), a {@code tokenType} claim distinguishing
 * ACCESS/REFRESH tokens, and the granted roles as a claim.
 */
@Service
public class JwtService {

    public static final String TOKEN_TYPE_ACCESS = "ACCESS";
    public static final String TOKEN_TYPE_REFRESH = "REFRESH";

    private static final String CLAIM_TOKEN_TYPE = "tokenType";
    private static final String CLAIM_ROLES = "roles";
    private static final int MIN_SECRET_BYTES = 32;

    private final SecretKey signingKey;
    private final Duration accessTokenTtl;
    private final Duration refreshTokenTtl;
    private final String issuer;

    public JwtService(JwtProperties properties) {
        byte[] keyBytes = properties.jwtSecret().getBytes(StandardCharsets.UTF_8);
        if (keyBytes.length < MIN_SECRET_BYTES) {
            throw new IllegalStateException(
                "sentinelwatch.security.jwt-secret must be at least " + MIN_SECRET_BYTES
                    + " bytes for HS256 (got " + keyBytes.length + ")");
        }
        this.signingKey = Keys.hmacShaKeyFor(keyBytes);
        this.accessTokenTtl = properties.accessTokenTtl();
        this.refreshTokenTtl = properties.refreshTokenTtl();
        this.issuer = properties.issuer();
    }

    public String generateAccessToken(SecurityUser user) {
        return generate(user, TOKEN_TYPE_ACCESS, accessTokenTtl);
    }

    public String generateRefreshToken(SecurityUser user) {
        return generate(user, TOKEN_TYPE_REFRESH, refreshTokenTtl);
    }

    public long accessTokenTtlSeconds() {
        return accessTokenTtl.toSeconds();
    }

    /**
     * Extracts and validates the subject of an ACCESS token. Throws
     * {@link JwtException} for invalid signatures, wrong type, expired tokens
     * or mismatched issuer.
     */
    public String extractAccessTokenUsername(String token) {
        return parseAndRequireType(token, TOKEN_TYPE_ACCESS).getSubject();
    }

    /**
     * Validates a REFRESH token and returns its subject, or throws
     * {@link JwtException} when the token is invalid or not a refresh token.
     */
    public String extractRefreshTokenUsername(String token) {
        return parseAndRequireType(token, TOKEN_TYPE_REFRESH).getSubject();
    }

    private String generate(SecurityUser user, String tokenType, Duration ttl) {
        Date now = new Date();
        List<String> roles = user.getAuthorities().stream()
            .map(GrantedAuthority::getAuthority)
            .toList();

        return Jwts.builder()
            .subject(user.getUsername())
            .issuer(issuer)
            .claim(CLAIM_TOKEN_TYPE, tokenType)
            .claim(CLAIM_ROLES, roles)
            .issuedAt(now)
            .expiration(new Date(now.getTime() + ttl.toMillis()))
            .signWith(signingKey)
            .compact();
    }

    private Claims parseAndRequireType(String token, String expectedType) {
        Claims claims = Jwts.parser()
            .verifyWith(signingKey)
            .requireIssuer(issuer)
            .build()
            .parseSignedClaims(token)
            .getPayload();

        String actualType = claims.get(CLAIM_TOKEN_TYPE, String.class);
        if (!expectedType.equals(actualType)) {
            throw new JwtException("Unexpected token type '" + actualType + "' (expected " + expectedType + ")");
        }
        return claims;
    }
}

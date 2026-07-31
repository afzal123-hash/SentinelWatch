package com.sentinelwatch.service;

import com.sentinelwatch.dto.auth.AuthResponse;
import com.sentinelwatch.dto.auth.LoginRequest;
import com.sentinelwatch.dto.auth.RefreshTokenRequest;
import com.sentinelwatch.entity.User;
import com.sentinelwatch.repository.UserRepository;
import com.sentinelwatch.security.JwtService;
import com.sentinelwatch.security.SecurityUser;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * Authentication use-cases: password login (via Spring's
 * {@link AuthenticationManager}), refresh-token rotation, and the issuing of a
 * short-lived access + long-lived refresh token pair.
 */
@Service
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final UserRepository userRepository;

    public AuthService(
        AuthenticationManager authenticationManager,
        JwtService jwtService,
        UserRepository userRepository
    ) {
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.userRepository = userRepository;
    }

    @Transactional(readOnly = true)
    public AuthResponse authenticate(LoginRequest request) {
        authenticationManager.authenticate(
            new UsernamePasswordAuthenticationToken(request.username(), request.password()));

        User user = loadUser(request.username());
        return issueTokenPair(user);
    }

    @Transactional(readOnly = true)
    public AuthResponse refresh(RefreshTokenRequest request) {
        String username = jwtService.extractRefreshTokenUsername(request.refreshToken());
        return issueTokenPair(loadUser(username));
    }

    private User loadUser(String username) {
        return userRepository.findByUsername(username)
            .orElseThrow(() -> new UsernameNotFoundException("User '" + username + "' not found"));
    }

    private AuthResponse issueTokenPair(User user) {
        SecurityUser principal = new SecurityUser(user);
        List<String> roles = principal.getAuthorities().stream()
            .map(authority -> authority.getAuthority())
            .toList();

        return new AuthResponse(
            jwtService.generateAccessToken(principal),
            jwtService.generateRefreshToken(principal),
            AuthResponse.TOKEN_TYPE_BEARER,
            user.getUsername(),
            roles,
            jwtService.accessTokenTtlSeconds());
    }
}

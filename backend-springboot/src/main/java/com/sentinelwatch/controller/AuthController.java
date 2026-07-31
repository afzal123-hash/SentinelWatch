package com.sentinelwatch.controller;

import com.sentinelwatch.dto.auth.AuthResponse;
import com.sentinelwatch.dto.auth.LoginRequest;
import com.sentinelwatch.dto.auth.RefreshTokenRequest;
import com.sentinelwatch.dto.auth.UserProfileResponse;
import com.sentinelwatch.security.SecurityUser;
import com.sentinelwatch.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Stateless JWT authentication endpoints. Public per {@code SecurityConfig};
 * request bodies are validated with Bean Validation before reaching the
 * service layer.
 */
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody LoginRequest request) {
        return ResponseEntity.ok(authService.authenticate(request));
    }

    @PostMapping("/refresh")
    public ResponseEntity<AuthResponse> refresh(@Valid @RequestBody RefreshTokenRequest request) {
        return ResponseEntity.ok(authService.refresh(request));
    }

    @GetMapping("/me")
    public ResponseEntity<UserProfileResponse> me(@AuthenticationPrincipal SecurityUser principal) {
        if (principal == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        return ResponseEntity.ok(new UserProfileResponse(
            principal.getUsername(),
            principal.user().getEmail(),
            principal.getAuthorities().stream().map(authority -> authority.getAuthority()).toList()));
    }
}

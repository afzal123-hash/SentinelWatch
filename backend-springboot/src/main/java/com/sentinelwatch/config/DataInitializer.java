package com.sentinelwatch.config;

import com.sentinelwatch.entity.Role;
import com.sentinelwatch.entity.RoleName;
import com.sentinelwatch.entity.User;
import com.sentinelwatch.repository.RoleRepository;
import com.sentinelwatch.repository.UserRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Set;

/**
 * Bootstraps RBAC roles and the default administrator on startup. Safe to run
 * repeatedly: roles are looked up first, and the admin is only created when it
 * does not exist yet.
 */
@Slf4j
@Component
public class DataInitializer implements CommandLineRunner {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtProperties jwtProperties;

    public DataInitializer(
        UserRepository userRepository,
        RoleRepository roleRepository,
        PasswordEncoder passwordEncoder,
        JwtProperties jwtProperties
    ) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtProperties = jwtProperties;
    }

    @Override
    @Transactional
    public void run(String... args) {
        Role adminRole = ensureRole(RoleName.ROLE_ADMIN);
        ensureRole(RoleName.ROLE_ANALYST);
        ensureRole(RoleName.ROLE_AUDITOR);

        String adminUsername = jwtProperties.seedAdminUsername();
        if (userRepository.existsByUsername(adminUsername)) {
            return;
        }

        User admin = new User();
        admin.setUsername(adminUsername);
        admin.setEmail(adminUsername + "@sentinelwatch.local");
        admin.setPasswordHash(passwordEncoder.encode(jwtProperties.seedAdminPassword()));
        admin.setEnabled(true);
        admin.setCreatedAt(Instant.now());
        admin.setRoles(Set.of(adminRole));
        userRepository.save(admin);

        log.warn("Seeded default administrator '{}'. Change the password immediately in production.",
            adminUsername);
    }

    private Role ensureRole(RoleName name) {
        return roleRepository.findByName(name).orElseGet(() -> {
            Role role = new Role(name);
            return roleRepository.save(role);
        });
    }
}

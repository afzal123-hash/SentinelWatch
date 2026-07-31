package com.sentinelwatch.repository;

import com.sentinelwatch.entity.Role;
import com.sentinelwatch.entity.RoleName;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

/**
 * Data access for {@link Role} catalog rows (seeded by {@code schema.sql}
 * and {@code DataInitializer}).
 */
public interface RoleRepository extends JpaRepository<Role, Long> {

    Optional<Role> findByName(RoleName name);
}

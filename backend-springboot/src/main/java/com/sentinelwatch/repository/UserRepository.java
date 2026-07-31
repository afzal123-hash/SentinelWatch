package com.sentinelwatch.repository;

import com.sentinelwatch.entity.User;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

/**
 * Data access for {@link User} accounts. Authentication paths use
 * {@link #findByUsername(String)} with an {@code @EntityGraph} so roles load
 * in one query.
 */
public interface UserRepository extends JpaRepository<User, Long> {

    /**
     * Loads a user together with its roles in a single query (fetch join),
     * avoiding the classic many-to-many N+1 problem on authentication.
     */
    @EntityGraph(attributePaths = "roles")
    Optional<User> findByUsername(String username);

    boolean existsByUsername(String username);

    boolean existsByEmail(String email);
}

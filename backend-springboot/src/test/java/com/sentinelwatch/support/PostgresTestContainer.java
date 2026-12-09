package com.sentinelwatch.support;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/**
 * Shared PostgreSQL instance for integration tests.
 *
 * <p>{@link ServiceConnection} maps the container's host, port, database and
 * credentials onto {@code spring.datasource.*} automatically, so tests exercise
 * the real dialect (JSONB, {@code ON CONFLICT}, {@code gen_random_uuid()}) that
 * {@code schema.sql} and the batched ingestion repository depend on. An in-memory
 * substitute would silently diverge from production SQL.
 *
 * <p>Annotated classes pair this with
 * {@code @Testcontainers(disabledWithoutDocker = true)} so the suite skips
 * instead of failing on machines without a Docker daemon.
 */
@TestConfiguration(proxyBeanMethods = false)
public class PostgresTestContainer {

    /**
     * Pinned to the same major version as {@code docker-compose.yml} so tests
     * cannot pass against a dialect the application never runs on.
     */
    @Bean
    @ServiceConnection
    PostgreSQLContainer<?> postgresContainer() {
        return new PostgreSQLContainer<>(DockerImageName.parse("postgres:16-alpine"))
            .withDatabaseName("sentinelwatch")
            .withUsername("sentinelwatch")
            .withPassword("sentinelwatch");
    }
}
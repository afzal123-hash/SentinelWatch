package com.sentinelwatch;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/**
 * SentinelWatch Backend — Spring Boot 3 / Java 21 entry point.
 *
 * <p>Bootstrap order: configuration properties are scanned via
 * {@code @ConfigurationPropertiesScan} (see {@code sentinelwatch.*} in
 * {@code application.yml}), then the datasource is initialized from
 * {@code schema.sql} (idempotent {@code CREATE TABLE IF NOT EXISTS}), then
 * {@link com.sentinelwatch.config.DataInitializer} seeds the RBAC roles and the
 * default administrator account.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
public class SentinelWatchApplication {

    public static void main(String[] args) {
        SpringApplication.run(SentinelWatchApplication.class, args);
    }
}

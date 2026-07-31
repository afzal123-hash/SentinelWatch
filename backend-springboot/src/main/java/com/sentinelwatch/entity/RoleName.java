package com.sentinelwatch.entity;

/**
 * RBAC role identifiers, persisted as their {@code name()} value in the
 * {@code roles} table (e.g. {@code ROLE_ADMIN}).
 */
public enum RoleName {
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_AUDITOR
}

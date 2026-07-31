# syntax=docker/dockerfile:1
# ---------------------------------------------------------------------------
# SentinelWatch backend (Spring Boot 3 / Java 21) - multi-stage production image
#
#   Build stage : maven + eclipse-temurin 21 (compile, no tests; tests run in CI)
#   Runtime     : eclipse-temurin 21 JRE, non-root user, curl for HEALTHCHECK
#
# Build:
#   docker build -t sentinelwatch-backend -f backend-springboot/Dockerfile backend-springboot
# ---------------------------------------------------------------------------

FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /workspace

# Layer-cache dependency resolution before copying sources.
COPY pom.xml .
RUN --mount=type=cache,target=/root/.m2 mvn -B -q dependency:go-offline

COPY src ./src
RUN --mount=type=cache,target=/root/.m2 mvn -B -q -DskipTests package
RUN cp target/*.jar app.jar

# ---------------------------------------------------------------------------

FROM eclipse-temurin:21-jre-jammy AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system app \
    && useradd --system --gid app --no-create-home app

WORKDIR /app
COPY --from=build /workspace/app.jar app.jar

RUN mkdir -p /app/logs && chown -R app:app /app

USER app

EXPOSE 8080

ENV JAVA_OPTS="-XX:MaxRAMPercentage=75.0 -XX:+ExitOnOutOfMemoryError"
ENV LOG_DIR=/app/logs

ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar app.jar"]

# Readiness: HTTP 200 + body from /api/health. The endpoint returns 503 when
# PostgreSQL is unreachable, which fails the health check and triggers a
# container restart by the orchestrator.
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD-SHELL "curl -fsS http://127.0.0.1:8080/api/health >/dev/null 2>&1 || exit 1"

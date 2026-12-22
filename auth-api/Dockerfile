# syntax=docker/dockerfile:1.6
FROM eclipse-temurin:17-jdk-jammy AS builder

WORKDIR /workspace

COPY . .
RUN chmod +x gradlew \
    && ./gradlew :auth-api:bootJar --no-daemon


FROM eclipse-temurin:17-jre-alpine

# Apply Alpine security fixes published after the base image was built.
RUN apk upgrade --no-cache

WORKDIR /app

COPY --from=builder /workspace/auth-api/build/libs/auth-api.jar app.jar

EXPOSE 8080

# BusyBox wget ships with the Alpine base image; it exits non-zero on any non-2xx response.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/actuator/health/liveness || exit 1

ENTRYPOINT ["java", "-jar", "app.jar"]

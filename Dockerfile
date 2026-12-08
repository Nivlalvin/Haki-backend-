# Build
FROM eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY gradlew settings.gradle.kts build.gradle.kts ./
COPY gradle gradle
RUN ./gradlew --no-daemon dependencies > /dev/null
COPY src src
RUN ./gradlew --no-daemon installDist -x test

# Run as a non-root user. Secrets arrive as environment variables at runtime
# (e.g. `infisical run -- docker compose up` or your platform's secret store).
FROM eclipse-temurin:21-jre
RUN useradd --system --uid 10001 haki && mkdir -p /data/objects && chown haki /data/objects
COPY --from=build /src/build/install/haki-backend /opt/haki-backend
USER haki
ENV HAKIFLOW_STORAGE_DIR=/data/objects PORT=8080
EXPOSE 8080
ENTRYPOINT ["/opt/haki-backend/bin/haki-backend"]
CMD ["serve"]

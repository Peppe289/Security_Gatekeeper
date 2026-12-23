# ---- build -------------------------------------------------------------------------
# Runs on the build host's platform: the jar is architecture-independent, so Maven never runs
# under emulation and only the runtime stage below is built once per target platform.
FROM --platform=$BUILDPLATFORM eclipse-temurin:25-jdk-alpine AS build
WORKDIR /workspace
COPY .mvn .mvn
COPY mvnw pom.xml ./
RUN ./mvnw -B -q dependency:go-offline
COPY src src
# Tests run in CI / locally with Docker available (Testcontainers); the image build only packages,
# so it does not even compile them (src/test is not in the build context, see .dockerignore).
RUN ./mvnw -B -q -Dmaven.test.skip=true package \
 && java -Djarmode=tools -jar target/security_gatekeeper-*.jar extract --layers --launcher --destination extracted

# ---- runtime -----------------------------------------------------------------------
FROM eclipse-temurin:25-jre-alpine
# Security fix: the base image still ships busybox 1.37.0-r31, which has a High vulnerability
# reported by Snyk (SNYK-ALPINE324-BUSYBOX-24543483). Remove once it includes 1.37.0-r35 or later.
RUN apk upgrade --no-cache busybox busybox-binsh ssl_client
RUN addgroup -S gatekeeper && adduser -S -G gatekeeper -H gatekeeper \
 && mkdir -p /var/lib/gatekeeper/anchors && chown -R gatekeeper:gatekeeper /var/lib/gatekeeper
WORKDIR /app
# Layered copy: dependencies change rarely, so rebuilding after a code change is fast.
COPY --from=build /workspace/extracted/dependencies/ ./
COPY --from=build /workspace/extracted/spring-boot-loader/ ./
COPY --from=build /workspace/extracted/snapshot-dependencies/ ./
COPY --from=build /workspace/extracted/application/ ./
USER gatekeeper
EXPOSE 8080
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError"
HEALTHCHECK --interval=15s --timeout=3s --start-period=40s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/_gatekeeper/health || exit 1
ENTRYPOINT ["java", "org.springframework.boot.loader.launch.JarLauncher"]

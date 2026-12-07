package io.github.peppe289.security_gatekeeper.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

/**
 * The admin needs exactly one secret, a clear-text password or a strong hash: the gateway must
 * not start (and generate one) without it, and a password is never mistaken for a hash.
 * Intervals and timeouts must be at least 1 ms, so a wrong value stops the startup instead of
 * breaking the gateway at run time.
 */
class GatewayPropertiesTest {

    private final Validator validator = Validation.buildDefaultValidatorFactory().getValidator();

    private Set<String> violations(GatewayProperties.Admin admin) {
        Set<String> paths = new HashSet<>();
        validator.validate(admin).forEach(v -> paths.add(v.getPropertyPath().toString()));
        return paths;
    }

    @ParameterizedTest
    @NullAndEmptySource
    void withoutAnySecretTheAdminIsInvalid(String password) {
        assertEquals(Set.of("exactlyOneSecretSet"), violations(new GatewayProperties.Admin("admin", password, "")));
    }

    @Test
    void blankPasswordIsInvalid() {
        assertEquals(Set.of("passwordNotBlank"), violations(new GatewayProperties.Admin("admin", "   ", null)));
    }

    @Test
    void bothSecretsTogetherAreInvalid() {
        assertEquals(Set.of("exactlyOneSecretSet"),
                violations(new GatewayProperties.Admin("admin", "s3cret", "{bcrypt}$2a$10$abc")));
    }

    /** A clear-text password is never mistaken for a hash, whatever it starts with. */
    @ParameterizedTest
    @ValueSource(strings = {"s3cret", "{noop}s3cret", "{bcrypt}not-a-hash", "{weird password"})
    void anyClearTextPasswordIsValid(String password) {
        assertTrue(violations(new GatewayProperties.Admin("admin", password, null)).isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"{bcrypt}$2a$10$abc", "{pbkdf2}abc", "{pbkdf2@SpringSecurity_v5_8}abc"})
    void strongHashIsValid(String hash) {
        assertTrue(violations(new GatewayProperties.Admin("admin", null, hash)).isEmpty());
    }

    /** Clear text in disguise, weak hashes, algorithms the classpath cannot check, or no id at all. */
    @ParameterizedTest
    @ValueSource(strings = {"{noop}s3cret", "{MD5}abc", "{SHA-256}abc", "{sha256}abc", "{argon2}abc", "{scrypt}abc",
            "$2a$10$abc", "{bcrypt}", "s3cret"})
    void otherHashesAreRefused(String hash) {
        assertEquals(Set.of("passwordHash"), violations(new GatewayProperties.Admin("admin", null, hash)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"PT0S", "-PT1S", "PT0.0005S"})
    void timeoutBelowOneMillisecondIsInvalid(String timeout) {
        Set<ConstraintViolation<GatewayProperties.Forwarder>> violations =
                validator.validate(new GatewayProperties.Forwarder(Duration.ofSeconds(5), Duration.parse(timeout)));

        assertEquals(1, violations.size());
        assertEquals("responseTimeout", violations.iterator().next().getPropertyPath().toString());
    }

    /** Read in whole milliseconds by the writer: 0.5 ms would become a poll(0) that spins. */
    @Test
    void auditFlushIntervalBelowOneMillisecondIsInvalid() {
        GatewayProperties.Audit audit = new GatewayProperties.Audit(10, 10, Duration.ofNanos(500_000),
                "k".repeat(32), List.of(), null, Duration.ofSeconds(60));

        Set<ConstraintViolation<GatewayProperties.Audit>> violations = validator.validate(audit);

        assertEquals(1, violations.size());
        assertEquals("flushInterval", violations.iterator().next().getPropertyPath().toString());
    }

    @Test
    void dashboardDurationsMayBeZeroButNotNegative() {
        assertTrue(validator.validate(new GatewayProperties.Dashboard(Duration.ZERO, Duration.ZERO, 50)).isEmpty());
        assertEquals(2, validator.validate(
                new GatewayProperties.Dashboard(Duration.ofSeconds(-1), Duration.ofSeconds(-1), 50)).size());
    }

    @Test
    void gatewayDoesNotStartWithAZeroTimeout() {
        new ApplicationContextRunner()
                .withUserConfiguration(PropertiesOnly.class)
                .withPropertyValues("gateway.admin.password=s3cret",
                        "gateway.audit.hmac-key=" + "k".repeat(32),
                        "gateway.forwarder.response-timeout=0s")
                .run(context -> assertThat(context).getFailure()
                        .rootCause().hasMessageContaining("forwarder.responseTimeout"));
    }

    @Test
    void gatewayDoesNotStartWithoutAnAdminSecret() {
        new ApplicationContextRunner()
                .withUserConfiguration(PropertiesOnly.class)
                .withPropertyValues("gateway.audit.hmac-key=" + "k".repeat(32))
                .run(context -> assertThat(context).getFailure()
                        .rootCause().hasMessageContaining("GATEWAY_ADMIN_PASSWORD_HASH"));
    }

    @EnableConfigurationProperties(GatewayProperties.class)
    static class PropertiesOnly {
    }

    @Test
    void toStringNeverShowsThePassword() {
        assertEquals("Admin[username=admin]", new GatewayProperties.Admin("admin", "s3cret", "").toString());
    }
}

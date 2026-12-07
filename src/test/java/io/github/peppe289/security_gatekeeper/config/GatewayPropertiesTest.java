package io.github.peppe289.security_gatekeeper.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

/**
 * The admin password is required: the gateway must not start (and generate one) without it.
 * Intervals and timeouts must be at least 1 ms, so a wrong value stops the startup instead of
 * breaking the gateway at run time.
 */
class GatewayPropertiesTest {

    private final Validator validator = Validation.buildDefaultValidatorFactory().getValidator();

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = "   ")
    void missingAdminPasswordIsInvalid(String password) {
        Set<ConstraintViolation<GatewayProperties.Admin>> violations =
                validator.validate(new GatewayProperties.Admin("admin", password));

        assertEquals(1, violations.size());
        assertEquals("password", violations.iterator().next().getPropertyPath().toString());
    }

    @Test
    void plainOrEncodedPasswordIsValid() {
        assertTrue(validator.validate(new GatewayProperties.Admin("admin", "s3cret")).isEmpty());
        assertTrue(validator.validate(new GatewayProperties.Admin("admin", "{bcrypt}$2a$10$abc")).isEmpty());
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

    @EnableConfigurationProperties(GatewayProperties.class)
    static class PropertiesOnly {
    }

    @Test
    void toStringNeverShowsThePassword() {
        assertEquals("Admin[username=admin]", new GatewayProperties.Admin("admin", "s3cret").toString());
    }
}

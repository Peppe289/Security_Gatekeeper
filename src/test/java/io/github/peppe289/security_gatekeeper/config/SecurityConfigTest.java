package io.github.peppe289.security_gatekeeper.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.peppe289.security_gatekeeper.support.TestProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;

/** The admin account: a clear-text password is always encoded, a hash is used as it is. */
class SecurityConfigTest {

    private final SecurityConfig config = new SecurityConfig();
    private final PasswordEncoder encoder = config.passwordEncoder();

    private UserDetails admin(String password, String passwordHash) {
        GatewayProperties properties = TestProperties.with(new GatewayProperties.Admin("admin", password, passwordHash));
        return config.adminUser(properties, encoder).loadUserByUsername("admin");
    }

    @ParameterizedTest
    @ValueSource(strings = {"s3cret", "{noop}s3cret", "{bcrypt}s3cret", "{s3cret"})
    void clearTextPasswordIsTakenLiterally(String password) {
        UserDetails admin = admin(password, null);

        assertTrue(admin.getPassword().startsWith("{bcrypt}"), "stored encoded, never as given");
        assertTrue(encoder.matches(password, admin.getPassword()));
    }

    /** It used to be taken as a hash because it starts with '{': then "s3cret" let anyone in. */
    @Test
    void noopPrefixIsPartOfThePassword() {
        UserDetails admin = admin("{noop}s3cret", null);

        assertTrue(encoder.matches("{noop}s3cret", admin.getPassword()));
        assertFalse(encoder.matches("s3cret", admin.getPassword()));
    }

    @Test
    void hashIsUsedAsItIs() {
        String hash = encoder.encode("s3cret");

        UserDetails admin = admin(null, hash);

        assertEquals(hash, admin.getPassword());
        assertTrue(encoder.matches("s3cret", admin.getPassword()));
    }
}

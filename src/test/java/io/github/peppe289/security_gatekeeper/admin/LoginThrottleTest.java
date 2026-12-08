package io.github.peppe289.security_gatekeeper.admin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.peppe289.security_gatekeeper.config.GatewayProperties;
import io.github.peppe289.security_gatekeeper.support.TestProperties;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.web.authentication.WebAuthenticationDetails;
import org.springframework.web.filter.OncePerRequestFilter;

/** Brute-force protection of the admin login: {@value #MAX_FAILURES} failures, then one attempt per minute. */
class LoginThrottleTest {

    private static final long MAX_FAILURES = 3;
    private static final Duration RECOVERY = Duration.ofMinutes(1);
    private static final String LOGIN = "/_gatekeeper/login";
    private static final String ATTACKER = "203.0.113.9";
    private static final String OTHER = "198.51.100.4";

    private final AtomicLong now = new AtomicLong();
    private LoginThrottle throttle;

    @BeforeEach
    void setUp() {
        GatewayProperties properties = TestProperties.with(new GatewayProperties.LoginThrottle(MAX_FAILURES, RECOVERY));
        throttle = new LoginThrottle(now::get, properties);
    }

    private static UsernamePasswordAuthenticationToken attempt(String ip) {
        UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken("admin", "wrong");
        auth.setDetails(new WebAuthenticationDetails(ip, null));
        return auth;
    }

    /** Uses up {@code ip}'s budget with failed attempts. */
    private void exhaust(String ip) {
        for (int i = 0; i < MAX_FAILURES; i++) {
            assertTrue(throttle.tryAttempt(ip));
            throttle.onFailure(new AuthenticationFailureBadCredentialsEvent(attempt(ip), new BadCredentialsException("x")));
        }
    }

    @Nested
    class Budget {

        @Test
        void unknownClientMayAttempt() {
            assertTrue(throttle.tryAttempt(ATTACKER));
        }

        @Test
        void usedUpBudgetBlocksOnlyThatClient() {
            exhaust(ATTACKER);

            assertFalse(throttle.tryAttempt(ATTACKER));
            assertTrue(throttle.tryAttempt(OTHER));
        }

        /** The bug this design fixes: failures counted afterwards let a parallel burst through. */
        /** An IPv6 host can pick any address of its /64: they all draw on one budget. */
        @Test
        void addressesOfOneIpv6Slash64ShareTheBudget() {
            exhaust("2001:db8:0:1::a");

            assertFalse(throttle.tryAttempt("2001:db8:0:1:ffff:ffff:ffff:ffff"));
            assertTrue(throttle.tryAttempt("2001:db8:0:2::a"), "another /64 is another client");

            throttle.onSuccess(new AuthenticationSuccessEvent(attempt("2001:db8:0:1::b")));
            assertTrue(throttle.tryAttempt("2001:db8:0:1::a"), "a login from the /64 restores its budget");
        }

        @Test
        void simultaneousAttemptsCannotExceedTheBudget() throws Exception {
            int attempts = 50;
            CountDownLatch start = new CountDownLatch(1);
            AtomicInteger allowed = new AtomicInteger();
            try (ExecutorService pool = Executors.newFixedThreadPool(8)) {
                for (int i = 0; i < attempts; i++) {
                    pool.submit(() -> {
                        start.await();
                        if (throttle.tryAttempt(ATTACKER)) {
                            allowed.incrementAndGet();
                        }
                        return null;
                    });
                }
                start.countDown();
            }
            assertEquals(MAX_FAILURES, allowed.get());
        }

        @Test
        void oneAttemptIsAllowedAgainAfterTheRecoveryPeriod() {
            exhaust(ATTACKER);

            now.addAndGet(RECOVERY.toNanos() - 1);
            assertFalse(throttle.tryAttempt(ATTACKER));
            now.addAndGet(1);
            assertTrue(throttle.tryAttempt(ATTACKER));
            assertFalse(throttle.tryAttempt(ATTACKER), "a single recovered attempt, not a new burst");
        }

        @Test
        void successfulLoginRestoresTheWholeBudget() {
            exhaust(ATTACKER);

            throttle.onSuccess(new AuthenticationSuccessEvent(attempt(ATTACKER)));

            for (int i = 0; i < MAX_FAILURES; i++) {
                assertTrue(throttle.tryAttempt(ATTACKER));
            }
        }

        @Test
        void eventsWithoutWebDetailsAreIgnored() {
            exhaust(ATTACKER);
            UsernamePasswordAuthenticationToken noDetails = new UsernamePasswordAuthenticationToken("admin", "x");

            throttle.onFailure(new AuthenticationFailureBadCredentialsEvent(noDetails, new BadCredentialsException("x")));
            throttle.onSuccess(new AuthenticationSuccessEvent(noDetails));

            assertFalse(throttle.tryAttempt(ATTACKER), "no IP: nothing to reset");
        }
    }

    @Nested
    class Filter {

        private OncePerRequestFilter filter;
        private MockHttpServletResponse response;

        @BeforeEach
        void createFilter() {
            filter = throttle.filter(LOGIN);
        }

        private MockFilterChain run(String method, String uri, String ip) throws Exception {
            MockHttpServletRequest request = new MockHttpServletRequest(method, uri);
            request.setRemoteAddr(ip);
            MockFilterChain chain = new MockFilterChain();
            response = new MockHttpServletResponse();
            filter.doFilter(request, response, chain);
            return chain;
        }

        @Test
        void everyLoginPostTakesATokenUntilTheClientIsRedirected() throws Exception {
            for (int i = 0; i < MAX_FAILURES; i++) {
                assertNotNull(run("POST", LOGIN, ATTACKER).getRequest(), "attempt " + (i + 1));
            }

            MockFilterChain chain = run("POST", LOGIN, ATTACKER);

            assertNull(chain.getRequest(), "the login must not be processed");
            assertEquals(LOGIN + "?blocked", response.getRedirectedUrl());
        }

        @Test
        void blockedClientPostingTheLoginIsRedirected() throws Exception {
            exhaust(ATTACKER);

            MockFilterChain chain = run("POST", LOGIN, ATTACKER);

            assertNull(chain.getRequest(), "the login must not be processed");
            assertEquals(LOGIN + "?blocked", response.getRedirectedUrl());
        }

        @Test
        void allowedClientReachesTheLogin() throws Exception {
            MockFilterChain chain = run("POST", LOGIN, ATTACKER);
            assertNotNull(chain.getRequest());
        }

        @Test
        void otherRequestsOfABlockedClientAreNotFiltered() throws Exception {
            exhaust(ATTACKER);

            assertNotNull(run("GET", LOGIN, ATTACKER).getRequest(), "the login page itself stays visible");
            assertNotNull(run("POST", "/_gatekeeper/routes", ATTACKER).getRequest());
        }
    }
}

package io.github.peppe289.security_gatekeeper.admin;

import io.github.peppe289.security_gatekeeper.config.GatewayProperties;
import io.github.peppe289.security_gatekeeper.core.ratelimit.ClientKey;
import io.github.peppe289.security_gatekeeper.ratelimit.NanoClock;
import io.github.peppe289.security_gatekeeper.ratelimit.RateLimiterService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.web.authentication.WebAuthenticationDetails;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Brute-force protection for the admin login, built on the same token buckets
 * as the proxy (in a separate registry): every login attempt from a client
 * (an IPv4 address or an IPv6 /64, see {@link ClientKey}) consumes a token
 * <em>before</em> the credentials are checked; when the bucket is empty,
 * attempts from that client are redirected to {@code login?blocked} until
 * it refills. A successful login resets the bucket, so in effect only failures
 * count.
 *
 * <p>Taking the token first is what makes the limit hold under concurrency:
 * counting failures afterwards would let every attempt sent at the same time
 * pass the check before any of them had failed.
 */
@Component
public class LoginThrottle {

    private static final Logger log = LoggerFactory.getLogger(LoginThrottle.class);
    private static final String KEY_PREFIX = "login|";

    private final RateLimiterService rateLimiter;
    private final long maxFailures;
    private final long nanosPerAttempt;

    public LoginThrottle(NanoClock clock, GatewayProperties properties) {
        // A dedicated registry: sharing the proxy's one would let anyone disable this protection by
        // filling it with proxied traffic from many addresses (new keys are refused once it is full).
        this.rateLimiter = new RateLimiterService(clock, properties);
        this.maxFailures = properties.loginThrottle().maxFailures();
        this.nanosPerAttempt = properties.loginThrottle().recovery().toNanos(); // at least 1 ms, validated
    }

    /**
     * Takes one login attempt from the budget of {@code clientIp}'s client (its /64 for IPv6).
     *
     * @return {@code false} if the budget is used up: the attempt must not be processed
     */
    public boolean tryAttempt(String clientIp) {
        return rateLimiter.tryAcquire(key(clientIp), maxFailures, nanosPerAttempt);
    }

    /** The attempt already took its token in {@link #tryAttempt}: a failure only needs logging. */
    @EventListener
    public void onFailure(AuthenticationFailureBadCredentialsEvent event) {
        String ip = clientIp(event.getAuthentication().getDetails());
        if (ip != null) {
            log.warn("Failed admin login from {}", ip);
        }
    }

    @EventListener
    public void onSuccess(AuthenticationSuccessEvent event) {
        String ip = clientIp(event.getAuthentication().getDetails());
        if (ip != null) {
            rateLimiter.reset(key(ip));
        }
    }

    private static String key(String clientIp) {
        return KEY_PREFIX + ClientKey.of(clientIp);
    }

    private static String clientIp(Object details) {
        return details instanceof WebAuthenticationDetails web ? web.getRemoteAddress() : null;
    }

    /** Servlet filter placed before the login processing filter. Not a bean: added to the security chain only. */
    public OncePerRequestFilter filter(String loginProcessingPath) {
        return new OncePerRequestFilter() {
            @Override
            protected boolean shouldNotFilter(HttpServletRequest request) {
                return !"POST".equals(request.getMethod())
                        || !request.getRequestURI().equals(request.getContextPath() + loginProcessingPath);
            }

            @Override
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                    throws ServletException, IOException {
                if (!tryAttempt(request.getRemoteAddr())) {
                    response.sendRedirect(request.getContextPath() + loginProcessingPath + "?blocked");
                    return;
                }
                chain.doFilter(request, response);
            }
        };
    }
}

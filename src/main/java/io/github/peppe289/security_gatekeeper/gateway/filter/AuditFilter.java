package io.github.peppe289.security_gatekeeper.gateway.filter;

import io.github.peppe289.security_gatekeeper.audit.AuditService;
import io.github.peppe289.security_gatekeeper.core.routing.AccessDecision;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.FilterOrder;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.GatewayFilter;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.GatewayFilterChain;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.ProxyExchange;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.ProxyOutcome;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * Outermost filter: records the final outcome of every request (allowed,
 * rejected or failed). The query string is never recorded, as it may carry
 * secrets.
 *
 * <p>A rejection is recorded at once. A forwarded request is recorded when its
 * body has been streamed, because only then is it known whether the client
 * received it whole: see {@link ProxyOutcome.Delivery}. If the gateway shuts down
 * first, it is recorded then, as {@link AccessDecision#SHUTDOWN_ABORTED}.
 */
@Component
@Order(FilterOrder.AUDIT)
public class AuditFilter implements GatewayFilter {

    private final AuditService audit;

    public AuditFilter(AuditService audit) {
        this.audit = audit;
    }

    @Override
    public ProxyOutcome filter(ProxyExchange exchange, GatewayFilterChain chain) {
        ProxyOutcome outcome;
        try {
            outcome = chain.proceed(exchange);
        } catch (RuntimeException e) {
            record(exchange, AccessDecision.FORWARD_FAILED, 500);
            throw e;
        }
        return switch (outcome) {
            case ProxyOutcome.Forwarded forwarded -> {
                int upstreamStatus = forwarded.response().status();
                AuditService.Pending pending = audit.pending(exchange.clientIp(), exchange.method(),
                        exchange.path(), exchange.routePrefix(), upstreamStatus);
                yield forwarded.whenDelivered(delivery -> pending.complete(decision(delivery),
                        status(delivery, upstreamStatus)));
            }
            case ProxyOutcome.Rejected rejected -> {
                record(exchange, rejected.decision(), rejected.status());
                yield rejected;
            }
        };
    }

    private void record(ProxyExchange exchange, AccessDecision decision, int status) {
        audit.record(exchange.clientIp(), exchange.method(), exchange.path(), exchange.routePrefix(), decision, status);
    }

    private static AccessDecision decision(ProxyOutcome.Delivery delivery) {
        return switch (delivery) {
            case COMPLETE -> AccessDecision.ALLOW;
            case CLIENT_GONE -> AccessDecision.CLIENT_ABORTED;
            case UPSTREAM_INTERRUPTED -> AccessDecision.UPSTREAM_ABORTED;
            case UPSTREAM_FAILED, ERROR -> AccessDecision.FORWARD_FAILED;
        };
    }

    /** The status the client actually received. */
    private static int status(ProxyOutcome.Delivery delivery, int upstreamStatus) {
        return switch (delivery) {
            case COMPLETE, CLIENT_GONE, UPSTREAM_INTERRUPTED -> upstreamStatus;
            case UPSTREAM_FAILED -> AccessDecision.FORWARD_FAILED.httpStatus();
            case ERROR -> 500;
        };
    }
}

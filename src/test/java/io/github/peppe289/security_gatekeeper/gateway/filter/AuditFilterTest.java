package io.github.peppe289.security_gatekeeper.gateway.filter;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

import io.github.peppe289.security_gatekeeper.audit.AuditService;
import io.github.peppe289.security_gatekeeper.core.routing.AccessDecision;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.GatewayFilterChain;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.ProxyExchange;
import io.github.peppe289.security_gatekeeper.gateway.forward.ForwardResponse;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.ProxyOutcome;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.ProxyOutcome.Delivery;
import java.io.ByteArrayInputStream;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class AuditFilterTest {

    @Mock
    private AuditService audit;
    @Mock
    private GatewayFilterChain chain;

    @InjectMocks
    private AuditFilter filter;

    @Test
    void recordsTheFinalOutcomeOnceAndReturnsIt() {
        ProxyExchange exchange = Exchanges.resolved(Exchanges.publicRoute("svc"), Map.of());
        ProxyOutcome rejected = ProxyOutcome.Rejected.of(AccessDecision.RATE_LIMITED);
        when(chain.proceed(exchange)).thenReturn(rejected);

        assertSame(rejected, filter.filter(exchange, chain));

        verify(audit).record(Exchanges.CLIENT_IP, "GET", "/svc/api", "svc", AccessDecision.RATE_LIMITED, 429);
        verifyNoMoreInteractions(audit);
    }

    /** The status line is the upstream's (206 here) unless the client got a 502 or a 500 instead. */
    @ParameterizedTest
    @CsvSource({
            "COMPLETE,             ALLOW,            206",
            "CLIENT_GONE,          CLIENT_ABORTED,   206",
            "UPSTREAM_INTERRUPTED, UPSTREAM_ABORTED, 206",
            "UPSTREAM_FAILED,      FORWARD_FAILED,   502",
            "ERROR,                FORWARD_FAILED,   500"})
    void forwardedRequestIsRecordedOnceDelivered(Delivery delivery, AccessDecision decision, int status) {
        ProxyExchange exchange = Exchanges.resolved(Exchanges.publicRoute("svc"), Map.of());
        ForwardResponse response = new ForwardResponse(206, Map.of(), new ByteArrayInputStream(new byte[0]));
        when(chain.proceed(exchange)).thenReturn(new ProxyOutcome.Forwarded(response));
        AuditService.Pending pending = mock(AuditService.Pending.class);
        when(audit.pending(Exchanges.CLIENT_IP, "GET", "/svc/api", "svc", 206)).thenReturn(pending);

        ProxyOutcome.Forwarded outcome = (ProxyOutcome.Forwarded) filter.filter(exchange, chain);

        assertSame(response, outcome.response());
        verifyNoInteractions(pending); // the body has not been streamed yet
        outcome.onDelivered().accept(delivery);
        verify(pending).complete(decision, status);
        verify(audit, never()).record(any(), any(), any(), any(), any(), anyInt());
    }

    @Test
    void neverRecordsTheQueryString() {
        ProxyExchange exchange = new ProxyExchange("POST", "/svc/login", "token=secret", Map.of(),
                new ByteArrayInputStream(new byte[0]), 0, Exchanges.CLIENT_IP, "https");
        when(chain.proceed(exchange)).thenReturn(ProxyOutcome.Rejected.of(AccessDecision.ROUTE_NOT_FOUND));

        filter.filter(exchange, chain);

        verify(audit).record(Exchanges.CLIENT_IP, "POST", "/svc/login", "", AccessDecision.ROUTE_NOT_FOUND, 404);
    }

    @Test
    void unexpectedFailureIsRecordedAs500AndRethrown() {
        ProxyExchange exchange = Exchanges.resolved(Exchanges.publicRoute("svc"), Map.of());
        IllegalStateException failure = new IllegalStateException("bug");
        when(chain.proceed(exchange)).thenThrow(failure);

        assertSame(failure, assertThrows(IllegalStateException.class, () -> filter.filter(exchange, chain)));

        verify(audit).record(Exchanges.CLIENT_IP, "GET", "/svc/api", "svc", AccessDecision.FORWARD_FAILED, 500);
        verifyNoMoreInteractions(audit);
    }
}

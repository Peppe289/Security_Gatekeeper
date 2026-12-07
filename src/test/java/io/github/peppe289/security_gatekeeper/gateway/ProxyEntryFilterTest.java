package io.github.peppe289.security_gatekeeper.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.peppe289.security_gatekeeper.gateway.forward.ForwardResponse;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.GatewayPipeline;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.ProxyOutcome;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.ProxyOutcome.Delivery;
import io.github.peppe289.security_gatekeeper.monitoring.InFlightRequests;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

/** How the delivery of an upstream response is reported, without a server or a network. */
class ProxyEntryFilterTest {

    private final List<Delivery> deliveries = new ArrayList<>();

    private MockHttpServletResponse serve(InputStream upstreamBody) throws Exception {
        ProxyOutcome outcome = new ProxyOutcome.Forwarded(new ForwardResponse(200, Map.of(), upstreamBody),
                deliveries::add);
        ProxyEntryFilter filter = new ProxyEntryFilter(new GatewayPipeline(List.of((exchange, chain) -> outcome)),
                new InFlightRequests());
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(new MockHttpServletRequest("GET", "/svc/x"), response, new MockFilterChain());
        return response;
    }

    @Test
    void wholeBodyIsAComplete() throws Exception {
        MockHttpServletResponse response = serve(new ByteArrayInputStream("hello".getBytes(StandardCharsets.UTF_8)));

        assertEquals("hello", response.getContentAsString());
        assertEquals(List.of(Delivery.COMPLETE), deliveries);
    }

    /** Releasing the upstream connection comes after the delivery is settled: it cannot undo it. */
    @Test
    void failingToCloseTheUpstreamBodyKeepsTheDelivery() throws Exception {
        InputStream body = new ByteArrayInputStream("hello".getBytes(StandardCharsets.UTF_8)) {
            @Override
            public void close() throws IOException {
                throw new IOException("connection reset on close");
            }
        };

        MockHttpServletResponse response = serve(body);

        assertEquals(200, response.getStatus());
        assertEquals("hello", response.getContentAsString());
        assertEquals(List.of(Delivery.COMPLETE), deliveries);
    }
}

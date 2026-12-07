package io.github.peppe289.security_gatekeeper.gateway;

import io.github.peppe289.security_gatekeeper.core.routing.AccessDecision;
import io.github.peppe289.security_gatekeeper.gateway.forward.ForwardResponse;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.GatewayPipeline;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.ProxyExchange;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.ProxyOutcome;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.ProxyOutcome.Delivery;
import io.github.peppe289.security_gatekeeper.monitoring.InFlightRequests;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.apache.catalina.connector.ClientAbortException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Servlet entry point of the reverse proxy. Every request outside the admin
 * namespace ({@value #ADMIN_PATH}) is converted into a {@link ProxyExchange},
 * run through the {@link GatewayPipeline} and answered directly, without
 * reaching Spring MVC.
 *
 * <p>Registered after Spring Security, so the request has already passed the
 * HTTP firewall (path normalization, encoded traversal rejection).
 */
public class ProxyEntryFilter extends OncePerRequestFilter {

    public static final String ADMIN_PATH = "/_gatekeeper";

    private static final Logger log = LoggerFactory.getLogger(ProxyEntryFilter.class);
    private static final int BUFFER_SIZE = 8192;

    private final GatewayPipeline pipeline;
    private final InFlightRequests inFlight;

    public ProxyEntryFilter(GatewayPipeline pipeline, InFlightRequests inFlight) {
        this.pipeline = pipeline;
        this.inFlight = inFlight;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = pathWithinApp(request);
        return path.equals(ADMIN_PATH) || path.startsWith(ADMIN_PATH + "/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        ProxyExchange exchange = new ProxyExchange(request.getMethod(), pathWithinApp(request), request.getQueryString(),
                headers(request), request.getInputStream(), request.getContentLengthLong(), request.getRemoteAddr(),
                request.getScheme());

        inFlight.enter();
        try {
            // ProxyOutcome is sealed: the compiler checks that every kind of outcome is answered.
            switch (pipeline.execute(exchange)) {
                case ProxyOutcome.Forwarded forwarded -> deliver(forwarded, response);
                case ProxyOutcome.Rejected rejected -> writeRejection(rejected, response);
            }
        } finally {
            inFlight.exit();
        }
    }

    /**
     * Streams the upstream response, then tells the outcome how its delivery ended (exactly
     * once, even if something unexpected is thrown).
     */
    private static void deliver(ProxyOutcome.Forwarded forwarded, HttpServletResponse response) throws IOException {
        Delivery delivery = Delivery.ERROR; // unless stream() returns
        try {
            delivery = stream(forwarded.response(), response);
        } finally {
            forwarded.onDelivered().accept(delivery);
        }
        if (delivery == Delivery.UPSTREAM_INTERRUPTED) {
            // Tomcat, the embedded server, handles this exception by skipping the error page
            // (it would be appended to the partial body) and, the response being committed,
            // closing the connection at once.
            throw new ClientAbortException("Upstream response body interrupted");
        }
    }

    /**
     * Copies the upstream response to the client. The two directions fail differently:
     * <ul>
     *   <li>the client went away: nothing is left to answer;</li>
     *   <li>the upstream failed before the response was committed: the client gets a 502;</li>
     *   <li>the upstream failed after: the caller closes the connection without ending the
     *       body, so the client sees the response is incomplete. Returning normally would end
     *       it properly (with chunked encoding, the final empty chunk) and a truncated body
     *       would look complete.</li>
     * </ul>
     */
    private static Delivery stream(ForwardResponse upstream, HttpServletResponse response) throws IOException {
        response.setStatus(upstream.status());
        upstream.headers().forEach((name, values) -> values.forEach(v -> response.addHeader(name, v)));
        InputStream in = upstream.body();
        try {
            OutputStream out = response.getOutputStream();
            byte[] buffer = new byte[BUFFER_SIZE];
            int n;
            while ((n = readUpstream(in, buffer)) >= 0) {
                out.write(buffer, 0, n);
            }
            // The end of the body (or all of a small one) may still sit in the container's
            // buffer: only sending it tells whether the client is still there.
            out.flush();
            return Delivery.COMPLETE;
        } catch (UpstreamBodyException e) {
            log.warn("Upstream failed mid-response: {}", e.getCause().toString());
            if (response.isCommitted()) {
                return Delivery.UPSTREAM_INTERRUPTED;
            }
            response.reset();
            writeRejection(ProxyOutcome.Rejected.of(AccessDecision.FORWARD_FAILED), response);
            return Delivery.UPSTREAM_FAILED;
        } catch (IOException e) {
            // Reading the upstream fails only with UpstreamBodyException: this is the client side.
            log.debug("Client went away mid-response: {}", e.toString());
            return Delivery.CLIENT_GONE;
        } finally {
            closeUpstream(in);
        }
    }

    /** By now the delivery is settled: failing to release the upstream connection does not change it. */
    private static void closeUpstream(InputStream in) {
        try {
            in.close();
        } catch (IOException e) {
            log.debug("Could not close the upstream body: {}", e.toString());
        }
    }

    private static int readUpstream(InputStream in, byte[] buffer) throws UpstreamBodyException {
        try {
            return in.read(buffer);
        } catch (IOException e) {
            throw new UpstreamBodyException(e);
        }
    }

    /** The upstream body could not be read to the end. */
    private static final class UpstreamBodyException extends IOException {
        UpstreamBodyException(IOException cause) {
            super(cause);
        }
    }

    /** RFC 9457 problem document. All values are constants: no request data is echoed back. */
    private static void writeRejection(ProxyOutcome.Rejected rejected, HttpServletResponse response) throws IOException {
        HttpStatus status = HttpStatus.resolve(rejected.status());
        String title = status == null ? "Error" : status.getReasonPhrase();
        String body = "{\"type\":\"about:blank\",\"title\":\"" + title + "\",\"status\":" + rejected.status()
                + ",\"detail\":\"" + rejected.decision().reason() + "\"}";
        response.setStatus(rejected.status());
        response.setContentType("application/problem+json");
        response.setHeader("Cache-Control", "no-store");
        if (rejected.retryAfterSeconds() > 0) {
            response.setHeader("Retry-After", Long.toString(rejected.retryAfterSeconds()));
        }
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        response.setContentLength(bytes.length);
        response.getOutputStream().write(bytes);
    }

    private static Map<String, List<String>> headers(HttpServletRequest request) {
        Map<String, List<String>> headers = new LinkedHashMap<>();
        for (String name : Collections.list(request.getHeaderNames())) {
            headers.put(name, Collections.list(request.getHeaders(name)));
        }
        return headers;
    }

    private static String pathWithinApp(HttpServletRequest request) {
        return request.getRequestURI().substring(request.getContextPath().length());
    }
}

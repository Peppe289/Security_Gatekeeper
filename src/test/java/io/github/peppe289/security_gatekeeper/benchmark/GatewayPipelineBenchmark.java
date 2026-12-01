package io.github.peppe289.security_gatekeeper.benchmark;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.github.peppe289.security_gatekeeper.config.GatewayProperties;
import io.github.peppe289.security_gatekeeper.core.crypto.Sha256;
import io.github.peppe289.security_gatekeeper.core.routing.RoutePolicy;
import io.github.peppe289.security_gatekeeper.gateway.filter.ApiKeyFilter;
import io.github.peppe289.security_gatekeeper.gateway.filter.RateLimitFilter;
import io.github.peppe289.security_gatekeeper.gateway.filter.RouteEnabledFilter;
import io.github.peppe289.security_gatekeeper.gateway.filter.RouteResolutionFilter;
import io.github.peppe289.security_gatekeeper.gateway.forward.ForwardResponse;
import io.github.peppe289.security_gatekeeper.gateway.forward.ProxyHeaders;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.GatewayPipeline;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.ProxyExchange;
import io.github.peppe289.security_gatekeeper.gateway.pipeline.ProxyOutcome;
import io.github.peppe289.security_gatekeeper.ratelimit.NanoClock;
import io.github.peppe289.security_gatekeeper.ratelimit.RateLimiterService;
import io.github.peppe289.security_gatekeeper.route.ApiKeyGenerator;
import io.github.peppe289.security_gatekeeper.route.RouteRepository;
import io.github.peppe289.security_gatekeeper.route.RouteService;
import io.github.peppe289.security_gatekeeper.support.TestProperties;
import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;

/**
 * Per-request overhead of the gateway before the upstream is called: building the exchange,
 * route resolution, the enabled / API key / rate limit checks, and the header rewriting. The
 * upstream call is replaced by a constant response, so the network does not dominate.
 */
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 5, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(2)
@State(Scope.Thread)
public class GatewayPipelineBenchmark {

    private static final String API_KEY = "gk_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG";
    private static final ProxyOutcome FORWARDED =
            new ProxyOutcome.Forwarded(new ForwardResponse(200, Map.of(), InputStream.nullInputStream()));

    private GatewayPipeline pipeline;
    private Map<String, List<String>> browserHeaders;
    private Map<String, List<String>> keyedHeaders;

    @Setup
    public void setUp() {
        GatewayProperties properties = TestProperties.defaults();
        RateLimiterService limiter = new RateLimiterService(NanoClock.system(), properties);
        // Rate limits high enough that the benchmark never gets rejected.
        RoutePolicy open = new RoutePolicy("public", "http://upstream:8080", true, null,
                RoutePolicy.MAX_BURST_CAPACITY, RoutePolicy.MAX_REFILL_PER_SECOND);
        RoutePolicy keyed = new RoutePolicy("keyed", "http://upstream:8080", true, Sha256.hex(API_KEY),
                RoutePolicy.MAX_BURST_CAPACITY, RoutePolicy.MAX_REFILL_PER_SECOND);
        RouteRepository repository = mock(RouteRepository.class);
        when(repository.findAll()).thenReturn(List.of(open, keyed));
        RouteService routes = new RouteService(repository, new ApiKeyGenerator(), limiter, properties);
        routes.refresh();

        pipeline = new GatewayPipeline(List.of(
                new RouteResolutionFilter(routes),
                new RouteEnabledFilter(),
                new ApiKeyFilter(properties),
                new RateLimitFilter(limiter),
                (exchange, chain) -> FORWARDED));

        browserHeaders = new LinkedHashMap<>();
        browserHeaders.put("Host", List.of("gateway.example"));
        browserHeaders.put("User-Agent", List.of("Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"));
        browserHeaders.put("Accept", List.of("text/html,application/xhtml+xml"));
        browserHeaders.put("Accept-Language", List.of("it-IT,it;q=0.9,en;q=0.8"));
        browserHeaders.put("Accept-Encoding", List.of("gzip, deflate, br"));
        browserHeaders.put("Connection", List.of("keep-alive"));
        browserHeaders.put("Cookie", List.of("theme=dark; GKSESSION=abc123"));
        browserHeaders.put("X-Forwarded-For", List.of("198.51.100.1"));
        keyedHeaders = new LinkedHashMap<>(browserHeaders);
        keyedHeaders.put("X-Api-Key", List.of(API_KEY));
    }

    private static ProxyExchange exchange(String path, Map<String, List<String>> headers) {
        return new ProxyExchange("GET", path, "page=2", headers, InputStream.nullInputStream(), -1,
                "203.0.113.7", "https");
    }

    /** Public route: every check passes, no hashing. */
    @Benchmark
    public ProxyOutcome publicRoute() {
        return pipeline.execute(exchange("/public/api/orders/42", browserHeaders));
    }

    /** Route protected by an API key: the key is hashed and compared on every request. */
    @Benchmark
    public ProxyOutcome apiKeyRoute() {
        return pipeline.execute(exchange("/keyed/api/orders/42", keyedHeaders));
    }

    /** Unknown prefix: rejected with 404 after the lookup. */
    @Benchmark
    public ProxyOutcome unknownRoute() {
        return pipeline.execute(exchange("/missing/api/orders/42", browserHeaders));
    }

    /** Header rewriting for the upstream (hop-by-hop, cookies, X-Forwarded-*). */
    @Benchmark
    public Map<String, List<String>> rewriteHeaders() {
        ProxyExchange exchange = exchange("/public/api/orders/42", keyedHeaders);
        exchange.resolveRoute("public", null, "/api/orders/42");
        return ProxyHeaders.forUpstream(exchange, "X-Api-Key", "GKSESSION");
    }
}

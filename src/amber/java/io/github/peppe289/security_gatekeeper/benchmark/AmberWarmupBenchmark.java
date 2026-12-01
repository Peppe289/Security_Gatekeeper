package io.github.peppe289.security_gatekeeper.benchmark;

import io.github.peppe289.security_gatekeeper.core.audit.AuditChain;
import io.github.peppe289.security_gatekeeper.core.audit.AuditRecord;
import io.github.peppe289.security_gatekeeper.core.crypto.Sha256;
import io.github.peppe289.security_gatekeeper.core.routing.AccessDecision;
import io.github.peppe289.security_gatekeeper.core.routing.PolicyEvaluator;
import io.github.peppe289.security_gatekeeper.core.routing.RoutePolicy;
import java.util.concurrent.TimeUnit;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.DynamicHalt;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;

/**
 * Hot paths whose fixed warm-up (5 x 1 s) proved too short or too noisy in the baseline, run
 * with AMBER's dynamic halt instead: warm-up iterations of 100 ms continue until the JPT
 * service's model ({@code oscnn}) classifies the series as steady (at most 500); then the last
 * 100 iterations are the measurement. Only compiled with {@code -Pamber}.
 */
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Measurement(iterations = 10, time = 1)
@Fork(2)
@State(Scope.Thread)
@DynamicHalt(model = "oscnn")
public class AmberWarmupBenchmark {

    private static final String API_KEY = "gk_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG";

    private RoutePolicy keyedRoute;
    private AuditChain chain;
    private long timestamp;

    @Setup(Level.Trial)
    public void setUpRoute() {
        keyedRoute = new RoutePolicy("keyed", "http://upstream:8080", true, Sha256.hex(API_KEY), 100, 50);
    }

    /** Reset per iteration so the chain state does not depend on how long the warm-up lasts. */
    @Setup(Level.Iteration)
    public void setUpChain() {
        chain = new AuditChain();
        timestamp = 1_700_000_000_000L;
    }

    /** SHA-256 of an API key (46 characters). */
    @Benchmark
    public String sha256OfApiKey() {
        return Sha256.hex(API_KEY);
    }

    /** API-key check run on every request to a protected route: hash + constant-time compare. */
    @Benchmark
    public AccessDecision checkApiKey() {
        return PolicyEvaluator.checkApiKey(keyedRoute, API_KEY);
    }

    /** One audit event appended to the hash chain. */
    @Benchmark
    public AuditRecord appendToAuditChain() {
        return chain.append(++timestamp, "203.0.113.7", "GET", "/svc/api/orders/42", "svc", "ALLOW", 200);
    }
}

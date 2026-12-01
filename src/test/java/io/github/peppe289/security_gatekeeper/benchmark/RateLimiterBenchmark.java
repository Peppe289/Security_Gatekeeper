package io.github.peppe289.security_gatekeeper.benchmark;

import io.github.peppe289.security_gatekeeper.ratelimit.NanoClock;
import io.github.peppe289.security_gatekeeper.ratelimit.RateLimiterService;
import io.github.peppe289.security_gatekeeper.support.TestProperties;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Threads;
import org.openjdk.jmh.annotations.Warmup;

/**
 * The shared rate-limiter registry under concurrency: 4 threads hitting different clients
 * (the common case) or the same client (one bucket, so one lock, for everybody).
 */
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 5, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(2)
public class RateLimiterBenchmark {

    /** Large enough that no request is ever rejected: the cost measured is the bookkeeping. */
    private static final long CAPACITY = 1_000_000_000L;
    private static final long NANOS_PER_TOKEN = 1;

    @State(Scope.Benchmark)
    public static class Registry {
        final RateLimiterService limiter = new RateLimiterService(NanoClock.system(), TestProperties.defaults());
        final AtomicInteger threads = new AtomicInteger();
    }

    @State(Scope.Thread)
    public static class Client {
        String ownKey;

        @Setup
        public void setUp(Registry registry) {
            ownKey = RateLimiterService.routeKey("svc", "10.0.0." + registry.threads.incrementAndGet());
        }
    }

    @Benchmark
    @Threads(4)
    public boolean distinctClients(Registry registry, Client client) {
        return registry.limiter.tryAcquire(client.ownKey, CAPACITY, NANOS_PER_TOKEN);
    }

    @Benchmark
    @Threads(4)
    public boolean sameClient(Registry registry) {
        return registry.limiter.tryAcquire("route:svc|10.0.0.1", CAPACITY, NANOS_PER_TOKEN);
    }
}

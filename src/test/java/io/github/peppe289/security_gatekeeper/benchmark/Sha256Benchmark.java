package io.github.peppe289.security_gatekeeper.benchmark;

import io.github.peppe289.security_gatekeeper.core.crypto.Sha256;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.concurrent.TimeUnit;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;

/**
 * SHA-256 as the gateway uses it: once per request on a route with an API key (the key, 46
 * characters) and once per audit event (the canonical record, about 256 characters).
 */
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 5, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(2)
@State(Scope.Thread)
public class Sha256Benchmark {

    @Param({"46", "256"})
    private int length;

    private String input;
    private String digest;
    private String otherDigest;

    @Setup
    public void setUp() {
        input = "k".repeat(length);
        digest = Sha256.hex(input);
        otherDigest = Sha256.hex(input + "x");
    }

    /** Full digest: provider lookup, hashing, hex encoding. */
    @Benchmark
    public String hex() {
        return Sha256.hex(input);
    }

    /** The provider lookup alone, done on every {@link Sha256#hex} call. */
    @Benchmark
    public MessageDigest digestLookup() throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-256");
    }

    /** API-key check: comparison of two digests that differ (constant time). */
    @Benchmark
    public boolean constantTimeEquals() {
        return Sha256.constantTimeEquals(digest, otherDigest);
    }
}

package io.github.peppe289.security_gatekeeper.benchmark;

import io.github.peppe289.security_gatekeeper.audit.AuditKeys;
import io.github.peppe289.security_gatekeeper.core.audit.AuditChain;
import io.github.peppe289.security_gatekeeper.core.audit.AuditRecord;
import io.github.peppe289.security_gatekeeper.support.TestProperties;
import java.util.concurrent.TimeUnit;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;

/**
 * Cost of the audit trail per event, on the writer thread: extending the hash chain and
 * signing the record with HMAC-SHA256; and per record during verification.
 */
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 5, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(2)
@State(Scope.Thread)
public class AuditBenchmark {

    private AuditChain chain;
    private AuditKeys keys;
    private AuditRecord record;
    private String message;
    private AuditKeys.Signature signature;
    private long timestamp;

    @Setup(Level.Iteration)
    public void setUp() {
        chain = new AuditChain();
        keys = new AuditKeys(TestProperties.defaults());
        timestamp = 1_700_000_000_000L;
        record = chain.append(timestamp, "203.0.113.7", "GET", "/svc/api/orders/42", "svc", "ALLOW", 200);
        message = "gatekeeper-audit-record-v1|node-1|" + record.getHash();
        signature = keys.sign(message);
    }

    /** One event appended to the chain: canonical serialization + SHA-256. */
    @Benchmark
    public AuditRecord appendToChain() {
        return chain.append(++timestamp, "203.0.113.7", "GET", "/svc/api/orders/42", "svc", "ALLOW", 200);
    }

    /** HMAC-SHA256 signature of a record (cached Mac per thread). */
    @Benchmark
    public AuditKeys.Signature signRecord() {
        return keys.sign(message);
    }

    /** Verification of one stored record: recompute its hash. */
    @Benchmark
    public boolean verifyRecordHash() {
        return record.isHashValid();
    }

    /** Verification of one stored record: check its HMAC. */
    @Benchmark
    public boolean verifySignature() {
        return keys.verify(signature.keyId(), message, signature.mac());
    }
}

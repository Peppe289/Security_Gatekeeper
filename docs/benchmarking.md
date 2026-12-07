# Microbenchmarking report

## Benchmarked methods and why

JMH 1.37, sources in `src/test/java/.../benchmark`. The chosen paths run **on every request**
or **audit event**, so their cost multiplies with traffic:

| Benchmark | What | Why |
|---|---|---|
| `TokenBucketBenchmark` | one rate-limit decision | every request |
| `Sha256Benchmark` | SHA-256 of an API key (46 chars) and of a record (256); `MessageDigest.getInstance` alone | every request on a protected route, every audit event |
| `AuditBenchmark` | chain append, HMAC signature, hash and MAC verification | every event; verification rereads the whole chain |
| `GatewayPipelineBenchmark` | the pipeline before forwarding (public, API-key and unknown route) and header rewriting | the gateway's fixed cost per request |
| `RateLimiterBenchmark` | the bucket registry with 4 threads, distinct clients vs one client | contention: one bucket, one lock |

## Configuration

`@Fork(2)`, `@Warmup(5 × 1 s)`, `@Measurement(5 × 1 s)`, `Mode.AverageTime` in ns, state per
thread. Run with `./mvnw -Pbenchmark -DskipTests verify`.

**Environment matters.** On a desktop PC errors were 80–160% of the score: iterations 2–7×
slower (background processes), a fork still speeding up while measured (JIT warm-up too short). All figures come from a dedicated machine: AMD Ryzen 5
3600, Arch Linux, OpenJDK 27, CPU governor `performance`, idle. Errors drop to 0.4–7%; scores are
`mean ± 99.9% confidence interval`. Raw JMH output: [`benchmarks/`](benchmarks/).

## Results and analysis

| Benchmark | Score |
|---|---|
| `TokenBucket.tryConsume` | 5.4 ± 0.1 ns |
| `RateLimiter`, 4 threads, distinct clients | 42.3 ± 0.1 ns |
| `RateLimiter`, 4 threads, same client | 466 ± 64 ns |
| `Audit.signRecord` (HMAC) | 300 ± 3 ns |
| `Audit.appendToChain` | 507 ± 36 ns |
| `Pipeline.unknownRoute` / `publicRoute` | 247 ± 25 / 399 ± 7 ns |
| `Pipeline.rewriteHeaders` | 1,735 ± 21 ns |

- **Bottleneck: SHA-256 provider lookup.** `Sha256.hex` called `MessageDigest.getInstance` on
  every call: 71 of the 182 ns to hash an API key (~39%).
- **Header rewriting** is the largest fixed cost per request (1.7 µs, 4× the whole check
  pipeline): new maps, sets and lower-cased names per header. Next to tune.
- **Contention**: one client hammering a route costs 11× more per decision than distinct
  clients, because every thread waits on the same bucket lock. Acceptable: that client is the one
  being limited.
- **Re-run, 7 Dec** ([`recheck.json`](benchmarks/recheck.json)): 25 of 27 scores within the old
  intervals; `rewriteHeaders` +2.9% (was 1,687 ± 12; now also writes `X-Real-IP`),
  `digestLookup` −8% (JDK only).

## Improvement made

One `MessageDigest` per thread, reused (`digest()` resets it). Before/after on the same machine:

| Benchmark | Before | After | |
|---|---|---|---|
| `Sha256.hex`, API key | 181.5 ± 13.4 ns | **122.2 ± 0.5 ns** | **−32.7%** |
| `Sha256.hex`, record | 299.7 ± 7.3 ns | **248.1 ± 7.9 ns** | **−17.2%** |
| `Pipeline.apiKeyRoute` | 668.3 ± 9.0 ns | **630.2 ± 4.1 ns** | **−5.7%** |
| `Pipeline.publicRoute` (no hashing) | 397.6 ns | 399.3 ns | unchanged |
| `Audit.appendToChain` | 535 ± 5 ns | 507 ± 36 ns | not significant |

The intervals of the first three do not overlap; those of the audit append (−5%) do, so no
claim is made.

## Test cases converted with JU2JMH

`AuditChainTest` (append, verify a chain) and `Sha256Test` (known vectors, constant-time
comparison), into `*_JU5Benchmark` next to the tests.

- The default and *tailored* strategies only recognise JUnit 4 `@Test`: on JUnit 5,
  empty classes. `--ju-runner-benchmark` works but runs each test through the JUnit
  Platform Launcher; it also ignored the method filter, and JavaParser rejected `permits` as a
  parameter name in an unrelated test (fixed by feeding it only these tests).
- **Review**: the generated benchmarks cost **336–357 µs**, almost all JUnit discovery and
  reflection. Refined `direct_*` versions call the test on an instance created once: **21 ns to
  4.8 µs**. Unreviewed, the conversion measured JUnit, not our code.

## Warm-up with AMBER

`AmberWarmupBenchmark` (`-Pamber`, `@DynamicHalt`): warm-up stops when the JPT model judges the
series steady, and the last 100 iterations become the result.
Setup: AMBER's `jmh-core` installed locally as `1.37-extended` (GPL-2.0, not committed) and
the JPT service on port 5001.

| Benchmark | Fixed warm-up | AMBER |
|---|---|---|
| `Sha256.hex`, API key | 122.2 ± 0.5 ns | 121.3 ± 0.9 ns |
| `appendToChain` | 507 ± 36 ns | 527.5 ± 0.9 ns |
| `checkApiKey` | — | 184.5 ± 1.0 ns |

All six forks halted after **100 warm-up iterations**, the first point the model is asked:
already steady. Same scores, but **~33 min against 20 s per benchmark**:
100 ms iterations lasted ~10 s. Also: the JPT service crashes unless `torch` is
imported before `tensorflow`, `OSCNN` returns the FCN model, and iterations hung until `-to 3s`.
For these small methods, the fixed warm-up suffices.

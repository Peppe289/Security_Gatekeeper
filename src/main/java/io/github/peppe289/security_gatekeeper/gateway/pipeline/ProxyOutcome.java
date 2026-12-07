package io.github.peppe289.security_gatekeeper.gateway.pipeline;

import io.github.peppe289.security_gatekeeper.core.routing.AccessDecision;
import io.github.peppe289.security_gatekeeper.gateway.forward.ForwardResponse;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * Result of the pipeline: either the upstream response, or a rejection
 * produced by one of the filters. Only a rejection has a decision at this point:
 * a forwarded request's is known once its response has been delivered.
 */
public sealed interface ProxyOutcome permits ProxyOutcome.Forwarded, ProxyOutcome.Rejected {

    /**
     * How a forwarded response reached the client. Known only once its body has been
     * streamed, after the pipeline returned.
     */
    enum Delivery {
        /** The whole body reached the client. */
        COMPLETE,
        /** The client went away before the end of the body. */
        CLIENT_GONE,
        /** The upstream body failed before anything was sent: the client got a 502 instead. */
        UPSTREAM_FAILED,
        /** The upstream body failed after the response was committed: the client got part of it. */
        UPSTREAM_INTERRUPTED,
        /** Unexpected error while answering. */
        ERROR
    }

    /**
     * @param onDelivered told exactly once, by whoever streams the response, how its delivery ended
     */
    record Forwarded(ForwardResponse response, Consumer<Delivery> onDelivered) implements ProxyOutcome {

        public Forwarded {
            Objects.requireNonNull(response);
            Objects.requireNonNull(onDelivered);
        }

        public Forwarded(ForwardResponse response) {
            this(response, delivery -> { });
        }

        /** The same response, with {@code listener} also told how its delivery ended. */
        public Forwarded whenDelivered(Consumer<Delivery> listener) {
            return new Forwarded(response, onDelivered.andThen(listener));
        }
    }

    /**
     * @param retryAfterSeconds value for {@code Retry-After}, {@code 0} for none
     */
    record Rejected(AccessDecision decision, int status, long retryAfterSeconds) implements ProxyOutcome {

        public static Rejected of(AccessDecision decision) {
            return new Rejected(decision, decision.httpStatus(), 0);
        }
    }
}

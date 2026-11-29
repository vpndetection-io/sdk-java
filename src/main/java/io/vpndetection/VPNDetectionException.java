package io.vpndetection;

import java.time.Duration;
import java.util.Optional;

/**
 * Every failure the client reports.
 *
 * <p>Unchecked, so a lookup can sit inside a stream, a lambda or a {@code CompletableFuture} chain
 * without being wrapped first. What went wrong is in {@link #kind()}, and {@link #retryable()}
 * answers whether trying again could help.
 *
 * <p>Not final, so that {@link OauthException} is one: a catch-all still catches an OAuth refusal.
 */
public class VPNDetectionException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    // The answer a capped lookup carried. Not serializable, so it does not survive serialization.
    private final transient Result result;
    private final ErrorKind kind;
    private final Integer statusCode;
    private final Duration retryAfter;

    public VPNDetectionException(ErrorKind kind, String message) {
        this(kind, message, null, null, null);
    }

    public VPNDetectionException(ErrorKind kind, String message, Throwable cause) {
        this(kind, message, null, null, cause);
    }

    public VPNDetectionException(
            ErrorKind kind, String message, Integer statusCode, Duration retryAfter, Throwable cause) {
        this(kind, message, statusCode, retryAfter, cause, null);
    }

    private VPNDetectionException(ErrorKind kind, String message, Integer statusCode, Duration retryAfter,
            Throwable cause, Result result) {
        super(message, cause);
        this.kind = kind;
        this.statusCode = statusCode;
        this.retryAfter = retryAfter;
        this.result = result;
    }

    /**
     * The failure for an answer that carries {@code cap_reached: true}: its organization's lookups
     * with every field are used, so the answer has the basics. Status 200, never retried, and the
     * answer rides along as {@link #result()}.
     */
    static VPNDetectionException capped(Result result) {
        return new VPNDetectionException(ErrorKind.QUOTA_EXCEEDED, CAPPED_MESSAGE, 200, null, null, result);
    }

    static final String CAPPED_MESSAGE =
            "the organization's lookups with every field are used; this answer has the basics";

    public ErrorKind kind() {
        return kind;
    }

    /** The HTTP status, absent when the request never produced a response. */
    public Optional<Integer> statusCode() {
        return Optional.ofNullable(statusCode);
    }

    /**
     * How long the API asked us to wait, from its {@code Retry-After} header.
     *
     * <p>Present only on a transient rate limit. Its absence on a 429 is what marks a spent
     * allowance, which no amount of retrying will clear.
     */
    public Optional<Duration> retryAfter() {
        return Optional.ofNullable(retryAfter);
    }

    /**
     * The answer a capped lookup came back with, which has the basics: present on a
     * {@link ErrorKind#QUOTA_EXCEEDED} failure whose status is 200, empty on every other failure.
     * A catch that wants to carry on reads it here.
     */
    public Optional<Result> result() {
        return Optional.ofNullable(result);
    }

    /** Whether retrying this exact request could succeed. */
    public boolean retryable() {
        return kind.retryable();
    }
}

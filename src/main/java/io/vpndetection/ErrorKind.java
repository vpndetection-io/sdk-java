package io.vpndetection;

/**
 * Why a request failed.
 *
 * <p>{@link #RATE_LIMITED} and {@link #QUOTA_EXCEEDED} both arrive as HTTP 429 and are NOT the
 * same thing. A rate limit is the API protecting itself and carries {@code Retry-After}; retrying
 * works. A spent quota carries no such header and retrying will not help until the quota resets
 * (or, for a paid key's overage cap, until it is raised). The header is the only thing that
 * distinguishes them.
 *
 * <p>An answer whose {@code cap_reached} is true (none is today) is a {@link #QUOTA_EXCEEDED} too,
 * a {@link CappedAnswerException} with status 200 and the answer as {@link
 * VPNDetectionException#result()}.
 */
public enum ErrorKind {
    BAD_REQUEST,
    UNAUTHORIZED,
    FORBIDDEN,
    RATE_LIMITED,
    QUOTA_EXCEEDED,
    SERVER_ERROR,
    NETWORK;

    /** Whether retrying the exact same request could succeed. */
    public boolean retryable() {
        return this == RATE_LIMITED || this == SERVER_ERROR || this == NETWORK;
    }
}

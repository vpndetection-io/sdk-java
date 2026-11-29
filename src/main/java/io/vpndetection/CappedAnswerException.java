package io.vpndetection;

/**
 * An answer with {@code cap_reached} true: the organization's lookups with every field are used
 * (a free key's for the UTC day, a paid key's quota or overage cap), so the API answered with the
 * basics. It is {@link ErrorKind#QUOTA_EXCEEDED}, never retried, with status 200, and carries the
 * answer as {@link #result()}, so a catch still has the basics. No client option turns it off.
 *
 * <p>A lookup, {@code myIp} with a key and a batch entry's value are one, fresh or from the cache.
 * A catch of {@link VPNDetectionException} still catches it. Any other {@code QUOTA_EXCEEDED}, a
 * 429 for one, is a plain {@link VPNDetectionException} with no {@link #result()}. A bogon and an
 * answer without a key never carry the flag, so they never raise it.
 */
public final class CappedAnswerException extends VPNDetectionException {
    private static final long serialVersionUID = 1L;

    private static final String MESSAGE =
            "the organization's lookups with every field are used; this answer has the basics";

    CappedAnswerException(Result result) {
        super(ErrorKind.QUOTA_EXCEEDED, MESSAGE, 200, null, null, result);
    }
}

package io.vpndetection;

/**
 * An answer whose {@code cap_reached} is true (none is today), as the error it raises, so an
 * integration never runs on without the fields it was built on. It is {@link
 * ErrorKind#QUOTA_EXCEEDED}, never retried, with status 200, and carries the answer as {@link
 * #result()}, so a catch still has it. No client option turns it off.
 *
 * <p>A lookup, {@code myIp} and a batch entry's value are one, fresh or from the cache. A catch of
 * {@link VPNDetectionException} still catches it. Any other {@code QUOTA_EXCEEDED}, a 429 for a
 * spent quota, is a plain {@link VPNDetectionException} with no {@link #result()}. A bogon never
 * carries the flag, so it never raises.
 */
public final class CappedAnswerException extends VPNDetectionException {
    private static final long serialVersionUID = 1L;

    private static final String MESSAGE =
            "the organization's lookups with every field are used; this answer has the basics";

    CappedAnswerException(Result result) {
        super(ErrorKind.QUOTA_EXCEEDED, MESSAGE, 200, null, null, result);
    }
}

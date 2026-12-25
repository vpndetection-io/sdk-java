package io.vpndetection.middleware;

import io.vpndetection.Result;
import io.vpndetection.VPNDetectionException;

import java.util.Optional;

/** What a middleware attached to the request, whether or not it succeeded. */
public final class Lookup {
    private final boolean blocked;
    private final String ip;
    private final Result result;
    private final VPNDetectionException error;
    private final boolean agentWithheld;

    Lookup(boolean blocked, String ip, Result result, VPNDetectionException error) {
        this(blocked, ip, result, error, false);
    }

    Lookup(boolean blocked, String ip, Result result, VPNDetectionException error, boolean agentWithheld) {
        this.blocked = blocked;
        this.ip = ip;
        this.result = result;
        this.error = error;
        this.agentWithheld = agentWithheld;
    }

    /** Whether the condition matched. Always false when no condition was configured. */
    public boolean isBlocked() {
        return blocked;
    }

    /** The address that was classified, as the selector resolved it. */
    public Optional<String> ip() {
        return Optional.ofNullable(ip);
    }

    /** The answer. Empty when the lookup failed, a capped one included. */
    public Optional<Result> result() {
        return Optional.ofNullable(result);
    }

    /**
     * Why the lookup failed. Empty when it succeeded. A capped lookup is {@link
     * io.vpndetection.ErrorKind#QUOTA_EXCEEDED} with status 200, and its {@link
     * VPNDetectionException#result()} is empty here: nothing of the capped answer is attached.
     */
    public Optional<VPNDetectionException> error() {
        return Optional.ofNullable(error);
    }

    /**
     * Whether {@code allowBots} is on, the client address is public and the request's {@code
     * User-Agent} named a crawler, but the lookup went without it: the address was already past {@link
     * Core#MAX_AGENTS_PER_ADDRESS} crawler agents this hour, or the crawler's name came after the
     * 1,024 bytes an agent is cut to. Read it before taking a missing {@code userAgent} verdict as
     * your plan not serving one, since here none was asked for.
     */
    public boolean isAgentWithheld() {
        return agentWithheld;
    }
}

package io.vpndetection;

import io.vpndetection.middleware.Core;
import io.vpndetection.middleware.Options;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

/** What the middleware takes from its caller without failing a request. */
class MiddlewareOptionsTest {
    @Test
    void aNullTimeoutIsTheDefault() {
        assertDoesNotThrow(() -> new Core<>(new Options<String>().apiKey("k").timeout(null), ip -> ip));
    }
}

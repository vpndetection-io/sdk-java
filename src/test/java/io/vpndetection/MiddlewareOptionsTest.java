package io.vpndetection;

import io.vpndetection.middleware.Core;
import io.vpndetection.middleware.Lookup;
import io.vpndetection.middleware.Options;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What the middleware takes from its caller without failing a request. */
class MiddlewareOptionsTest {
    private static final String IP = "66.249.66.1";

    @Test
    void aNullTimeoutIsTheDefault() {
        assertDoesNotThrow(() -> new Core<>(new Options<String>().apiKey("k").timeout(null), ip -> ip));
    }

    // Only a header reader of the caller's own can return a lone surrogate, which has no UTF-8.
    @Test
    void anAgentHoldingALoneSurrogateIsLookedUp() {
        StubHttpClient stub = StubHttpClient.of(Map.of(IP, StubHttpClient.Route.ok(
                "{\"ip\": \"" + IP + "\", \"is_vpn\": false}")));
        Core<String> core = new Core<>(new Options<String>().allowBots(true).onWarn(message -> {})
                        .client(VPNDetection.builder().httpClient(stub).build()),
                ip -> ip, ip -> "Googlebot/2.1 \ud800");
        Lookup lookup = core.evaluate(IP);
        assertTrue(lookup.result().isPresent());
        assertTrue(stub.calls.get(0).contains("user_agent=Googlebot"), stub.calls.toString());
    }
}

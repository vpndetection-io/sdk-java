package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.vpndetection.middleware.Core;
import io.vpndetection.middleware.Lookup;
import io.vpndetection.middleware.Options;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** A client the caller supplies can bring a transport of its own, which can throw anything. */
class TransportExceptionTest {
    // It is a failed lookup like any other: said, and let through, or refused under failClosed.
    @Test
    void aTransportsOwnExceptionNeverLeavesEvaluate() {
        for (boolean failClosed : new boolean[] {false, true}) {
            StubHttpClient http = StubHttpClient.responding(path -> {
                throw new IllegalStateException("a transport of the caller's own");
            });
            List<String> warnings = new ArrayList<>();
            try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").build()) {
                Core<String> core = new Core<>(new Options<String>().failClosed(failClosed).onWarn(warnings::add)
                        .blockCondition(Map.of("is_tor", true)).client(client), request -> request);

                Lookup lookup = core.evaluate("8.8.8.8");

                assertEquals(failClosed, lookup.isBlocked());
                assertTrue(lookup.result().isEmpty());
                assertEquals(ErrorKind.NETWORK, lookup.error().orElseThrow().kind());
                assertEquals(IllegalStateException.class, lookup.error().orElseThrow().getCause().getClass());
                assertEquals(1, warnings.size(), warnings.toString());
            }
        }
    }
}

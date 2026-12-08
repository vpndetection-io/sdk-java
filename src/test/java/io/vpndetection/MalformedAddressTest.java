package io.vpndetection;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A string that is no address is never answered as one. The API refuses it, as it does any
 * malformed address, so the stub's table of answers holds none of these.
 */
class MalformedAddressTest {
    private static VPNDetection clientOn(StubHttpClient http) {
        return VPNDetection.builder().httpClient(http).cacheEnabled(false).retries(0).build();
    }

    private static void assertRefused(VPNDetection client, String target) {
        VPNDetectionException e = assertThrows(VPNDetectionException.class, () -> client.lookup(target),
                "'" + target + "' was answered as an address");
        assertEquals(ErrorKind.BAD_REQUEST, e.kind(), target);
    }

    // The reader's field split drops the empty field a lone colon leaves, so "::1:" read as ::1 and
    // was answered locally as a bogon: no lookup, and no error for the caller to see.
    @Test
    void aColonAtAnEndThatNoDoubleColonHoldsIsNoAddress() {
        List<String> targets = List.of("::1:", ":1::2", "1:2:3:4:5:6:7:8:", ":1:2:3:4:5:6:7:8", "2001:db8::1:",
                "fe80::1:", ":", ":::");
        StubHttpClient http = StubHttpClient.of(Map.of());
        try (VPNDetection client = clientOn(http)) {
            for (String target : targets) {
                assertFalse(Bogon.isBogon(target), "'" + target + "' is no address, so no bogon");
                assertFalse(client.isBogon(target), "'" + target + "' is no address, so no bogon");
                assertRefused(client, target);
            }
        }
    }

    // A colon that belongs to a "::" is still an address.
    @Test
    void aColonThatADoubleColonHoldsIsStillAnAddress() {
        assertTrue(Bogon.isBogon("::1"));
        assertTrue(Bogon.isBogon("fe80::"));
        assertTrue(Bogon.isBogon("2001:db8::"));
        assertTrue(Bogon.isBogon("::"));
        assertFalse(Bogon.isBogon("2001:4860::"));
        assertFalse(Bogon.isBogon("2001:4860:1:2:3:4:5::"));
        assertFalse(Bogon.isBogon("2001:4860::2:3:4:5:6"));
        assertTrue(Bogon.isBogon("::ffff:10.0.0.1"));
    }
}

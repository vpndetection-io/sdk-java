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

    @Test
    void aDoubleColonMustStandForAtLeastOneGroup() {
        StubHttpClient http = StubHttpClient.of(Map.of());
        try (VPNDetection client = clientOn(http)) {
            for (String text : List.of("0:0:0:0::0:0:0:1", "fe80:0:0:0::0:0:0:1%eth0",
                    "0:0:0:0:0::ffff:10.0.0.1", "0:0:0:0:0::ffff:8.8.8.8")) {
                assertFalse(Bogon.isBogon(text), text);
                assertRefused(client, text);
            }
            assertTrue(http.calls.isEmpty(), http.calls.toString());
        }
        assertTrue(Bogon.isBogon("0:0:0::0:0:0:1"));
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

    // Character.digit reads other scripts' digits and fullwidth letters, so these spelled a bogon
    // that was answered locally, or an IPv4-mapped address that was sent as the IPv4 it carries.
    @Test
    void anotherScriptsDigitsAndFullwidthLettersAreNoHex() {
        String fullwidthFe80 = "ｆｅ８０::１";
        String arabicIndicLoopback = "::١";
        // ::ffff:0808:0808, every digit fullwidth: the IPv4 address 8.8.8.8, which the stub answers.
        String mapped = "::ffff:０８０８:０８０８";
        StubHttpClient http = StubHttpClient.of(Map.of("8.8.8.8",
                StubHttpClient.Route.ok("{\"ip\": \"8.8.8.8\", \"is_vpn\": false}")));
        try (VPNDetection client = clientOn(http)) {
            for (String target : List.of(fullwidthFe80, arabicIndicLoopback, mapped,
                    "２００１:4860::1", "2001:4860::٣")) {
                assertFalse(Bogon.isBogon(target), "'" + target + "' is no address, so no bogon");
                assertRefused(client, target);
            }
        }
        assertEquals(List.of(), http.calls.stream().filter(call -> call.endsWith("/8.8.8.8")).toList(),
                "the mapped spelling was sent as 8.8.8.8");
    }

    // The same reader's IPv4 half takes ASCII digits alone.
    @Test
    void anotherScriptsDigitsAreNoIpv4Octet() {
        StubHttpClient http = StubHttpClient.of(Map.of());
        try (VPNDetection client = clientOn(http)) {
            for (String target : List.of("１０.0.0.1", "10.0.0.١", "192.168.١.١",
                    "::ffff:１０.0.0.1")) {
                assertFalse(Bogon.isBogon(target), "'" + target + "' is no address, so no bogon");
                assertRefused(client, target);
            }
        }
    }

    // Some parsers read 010 as eight, and the API refuses it, so it names no private address.
    @Test
    void aLeadingZeroMakesNoAddressSoNoBogon() {
        for (String ip : new String[] {"010.0.0.1", "10.00.0.1", "127.0.0.01", "::ffff:010.0.0.1", "::010.0.0.1"}) {
            assertFalse(Bogon.isBogon(ip), ip);
        }
        for (String ip : new String[] {"0.0.0.0", "10.0.0.1", "::ffff:10.0.0.1", "::10.0.0.1"}) {
            assertTrue(Bogon.isBogon(ip), ip);
        }
    }
}

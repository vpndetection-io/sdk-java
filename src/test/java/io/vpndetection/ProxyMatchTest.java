package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.vpndetection.middleware.Condition;
import io.vpndetection.model.ProxyDetail;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

/** How a residential or mobile proxy matched: the address itself, or another in its IPv6 block. */
class ProxyMatchTest {
    private static final String IP = "2a02:8388:1a02:9d80::7a";

    @Test
    void aMatchIsReadAsServedOneThisReleaseWasNotBuiltWithIncluded() {
        for (String match : List.of("address", "block", "range")) {
            Result result = lookup("\"match\": \"" + match + "\", ");

            for (ProxyDetail detail : List.of(result.resproxy().orElseThrow(), result.mobproxy().orElseThrow())) {
                assertEquals(match, detail.getMatch().getValue());
                assertEquals(!match.equals("range"), detail.getMatch().isKnown());
            }
            assertNull(result.dcproxy().orElseThrow().getMatch(), "a datacenter proxy never carries one");
        }
        assertEquals(ProxyDetail.MatchEnum.BLOCK, lookup("\"match\": \"block\", ").resproxy().orElseThrow().getMatch());
        assertNull(lookup("").resproxy().orElseThrow().getMatch(), "an answer without one reads null");
    }

    @Test
    void aMatchThatIsNoStringFailsTheLookup() {
        for (String wrong : List.of("null", "7", "true", "[\"block\"]", "{}")) {
            VPNDetectionException e = assertThrows(VPNDetectionException.class,
                    () -> lookup("\"match\": " + wrong + ", "), wrong);

            assertEquals(ErrorKind.SERVER_ERROR, e.kind(), wrong);
            assertEquals(200, e.statusCode().orElseThrow(), wrong);
        }
    }

    @Test
    void aConditionNamesAMatchByItsConstantOrItsString() {
        Result result = lookup("\"match\": \"block\", ");

        for (Object block : List.of(ProxyDetail.MatchEnum.BLOCK, "block")) {
            assertTrue(Condition.matches(List.of(Map.of("resproxy", Map.of("match", block))), result));
        }
        assertFalse(Condition.matches(
                List.of(Map.of("resproxy", Map.of("match", ProxyDetail.MatchEnum.ADDRESS))), result));
    }

    // One lookup of an address all three proxy families answered, `match` written into the two that
    // carry it.
    private static Result lookup(String match) {
        String detail = "{%s\"provider\": \"soax\", \"provider_name\": \"SOAX\"}";
        StubHttpClient http = StubHttpClient.of(Map.of(IP, StubHttpClient.Route.ok(
                "{\"ip\": \"" + IP + "\", \"is_vpn\": false, \"is_resproxy\": true, \"is_mobproxy\": true,"
                + " \"is_dcproxy\": true, \"resproxy\": " + detail.formatted(match)
                + ", \"mobproxy\": " + detail.formatted(match) + ", \"dcproxy\": " + detail.formatted("") + "}")));
        try (VPNDetection client = VPNDetection.builder().httpClient(http).retries(0).build()) {
            return client.lookup(IP);
        }
    }
}

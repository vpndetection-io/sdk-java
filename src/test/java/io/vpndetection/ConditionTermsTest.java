package io.vpndetection;

import io.vpndetection.middleware.Condition;
import io.vpndetection.middleware.Core;
import io.vpndetection.middleware.Lookup;
import io.vpndetection.middleware.Options;
import io.vpndetection.model.UserAgentVerdict.VerdictEnum;
import org.junit.jupiter.api.Test;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The terms a block condition can be written with, and the members it can name. */
class ConditionTermsTest {
    private static final String PUBLIC = "45.83.91.1";

    @Test
    void anEnumValueOfTheApisStandsForItsString() {
        Map<String, Object> spoofed = Map.of("user_agent", Map.of("verdict", VerdictEnum.SPOOFED));
        Map<String, Object> either =
                Map.of("user_agent", Map.of("verdict", List.of(VerdictEnum.VERIFIED, VerdictEnum.SPOOFED)));
        Map<String, Object> verified = Map.of("user_agent", Map.of("verdict", VerdictEnum.VERIFIED));

        assertTrue(evaluate(spoofed, PUBLIC).isBlocked());
        assertTrue(evaluate(either, PUBLIC).isBlocked());
        assertFalse(evaluate(verified, PUBLIC).isBlocked());
    }

    @Test
    void aTermNoAnswerCanBeComparedWithIsRefusedByItsPath() {
        for (Object term : new Object[] {new String[] {"mullvad"}, new StringBuilder("mullvad"), 'm',
                LocalDate.of(2026, 9, 2), TimeUnit.DAYS, List.of("nordvpn", new int[] {1})}) {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> core(Map.of("is_vpn", true, "vpn", Map.of("provider", term))), term.toString());
            assertTrue(refused.getMessage().contains("vpn.provider"), refused.getMessage());
        }
        assertDoesNotThrow(() -> Condition.validate(List.of(Map.of("asn", Map.of("asn", List.of(9009L, "x")),
                "is_vpn", true, "is_tor", false))));
    }

    @Test
    void aNaNValueCannotMatchAnAnswer() {
        for (Object value : List.of(Double.NaN, List.of(1, Float.NaN))) {
            Options<String> options = new Options<String>().apiKey("k")
                    .blockCondition(Map.of("asn", Map.of("asn", value)));
            var error = assertThrows(IllegalArgumentException.class, () -> new Core<>(options, ip -> ip));
            assertTrue(error.getMessage().contains("asn.asn"), error::getMessage);
        }
        Options<String> valid = new Options<String>().apiKey("k")
                .blockCondition(Map.of("asn", Map.of("asn", 9009)));
        assertTrue(new Core<>(valid, ip -> ip).isBlocking());
    }

    // Every public visitor's answer carries no is_bogon here, which is not a member a plan leaves out.
    @Test
    void aConditionOnIsBogonMatchesABogonAndNoPublicAddress() {
        assertTrue(evaluate(Map.of("is_bogon", true), "10.0.0.1").isBlocked());
        assertFalse(evaluate(Map.of("is_bogon", true), PUBLIC).isBlocked());
    }

    private static Lookup evaluate(Map<String, Object> condition, String ip) {
        return core(condition).evaluate(ip);
    }

    // The missing-member setting that fails a request, so a member wrongly reported missing shows.
    private static Core<String> core(Map<String, Object> condition) {
        StubHttpClient stub = StubHttpClient.of(Map.of(PUBLIC, StubHttpClient.Route.ok(
                "{\"ip\": \"" + PUBLIC + "\", \"is_vpn\": true, \"user_agent\": {\"agent\": \"Googlebot\","
                        + " \"kind\": \"bot\", \"verdict\": \"spoofed\"}}")));
        Options<String> options = new Options<String>()
                .client(VPNDetection.builder().httpClient(stub).build())
                .onMissingField(Options.OnMissingField.THROW)
                .onWarn(message -> {})
                .blockCondition(condition);
        return new Core<>(options, ip -> ip);
    }
}

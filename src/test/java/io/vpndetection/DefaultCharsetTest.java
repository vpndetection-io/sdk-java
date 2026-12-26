package io.vpndetection;

import org.junit.jupiter.api.Test;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The pom runs every test with US-ASCII as the JVM's default charset, which Java 17 has under
 * {@code LANG=C}, so a body decoded in the default charset shows here.
 */
class DefaultCharsetTest {
    private static final String CITY = "S\u00e3o Paulo";

    @Test
    void anAnswerIsReadAsUtf8WhateverTheDefaultCharsetIs() {
        assertNotEquals(StandardCharsets.UTF_8, Charset.defaultCharset(), "the pom sets it, or this proves nothing");
        StubHttpClient stub = StubHttpClient.of(Map.of(
                "8.8.8.8", StubHttpClient.Route.ok(answer("8.8.8.8")),
                "9.9.9.9", StubHttpClient.Route.ok(answer("9.9.9.9")),
                "1.1.1.1", StubHttpClient.Route.ok(answer("1.1.1.1")),
                "myip", StubHttpClient.Route.ok(answer("4.4.4.4")),
                "4.4.4.4", new StubHttpClient.Route(403, "{\"error\": \"" + CITY + "\"}", Map.of()),
                "api/v1/database/list", StubHttpClient.Route.ok("{\"databases\": [{\"base\": \"vpn_ip\","
                        + " \"name\": \"" + CITY + "\", \"summary\": \"rows\", \"license_type\": \"standard\","
                        + " \"in_term\": true, \"open\": false, \"starts\": \"2026-01-01T00:00:00.000Z\","
                        + " \"expires\": null, \"renews_at\": null, \"notice_due_at\": null,"
                        + " \"standing\": \"licensed\", \"versions\": []}]}")));
        try (VPNDetection client = VPNDetection.builder().httpClient(stub).retries(0).build()) {
            assertEquals(CITY, city(client.lookup("8.8.8.8")));
            assertEquals(CITY, city(client.myIp()));
            client.lookupBatch(List.of("9.9.9.9", "1.1.1.1"))
                    .forEach((ip, entry) -> assertEquals(CITY, city(entry.orElseThrow()), ip));
            VPNDetectionException refused =
                    assertThrows(VPNDetectionException.class, () -> client.lookup("4.4.4.4"));
            assertEquals(CITY, refused.getMessage());
            assertEquals(CITY, client.database().list().get(0).getName());
        }
    }

    private static String city(Result result) {
        return result.location().orElseThrow().getCity();
    }

    private static String answer(String ip) {
        return "{\"ip\": \"" + ip + "\", \"is_vpn\": false, \"location\": {\"city\": \"" + CITY + "\","
                + " \"continent\": \"SA\", \"continent_name\": \"South America\", \"country\": \"BR\","
                + " \"country_name\": \"Brazil\", \"timezone\": \"America/Sao_Paulo\","
                + " \"currency_code\": \"BRL\", \"currency_name\": \"Real\", \"currency_symbol\": \"R$\","
                + " \"flag_emoji\": \"\ud83c\udde7\ud83c\uddf7\", \"flag_unicode\": \"U+1F1E7 U+1F1F7\"}}";
    }
}

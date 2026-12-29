package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.vpndetection.middleware.Core;
import io.vpndetection.middleware.Lookup;
import io.vpndetection.middleware.Options;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletionException;
import java.util.function.Supplier;

/**
 * The address is a path of its own on the API, so text that is no address is refused by lookup with
 * nothing sent. The stub answers whatever it is asked, as the API answers "myip" for the caller.
 */
class NotAddressTest {
    private static JsonNode data;

    @BeforeAll
    static void loadCorpus() throws IOException {
        data = new ObjectMapper().readTree(Path.of("testdata", "testdata.json").toFile());
    }

    @Test
    void textThatIsNoAddressIsRefusedWithNothingSent() {
        JsonNode section = data.get("notAddresses");
        JsonNode expect = section.get("expect");
        List<String> problems = new ArrayList<>();
        for (JsonNode entry : section.get("texts")) {
            String text = entry.asText();
            StubHttpClient http = StubHttpClient.echoing(Duration.ZERO);
            try (VPNDetection client = VPNDetection.builder().httpClient(http).retries(0).build()) {
                LookupOptions options = new LookupOptions().retries(2);
                List<Supplier<Result>> calls = List.of(
                        () -> client.lookup(text),
                        () -> client.lookup(text, options),
                        () -> joined(() -> client.lookupAsync(text).join()),
                        () -> joined(() -> client.lookupAsync(text, options).join()));
                for (Supplier<Result> call : calls) {
                    try {
                        call.get();
                        problems.add("'" + text + "' was answered");
                    } catch (VPNDetectionException e) {
                        assertEquals(expect.get("kind").asText(), e.kind().name().toLowerCase(), text);
                        assertEquals(expect.get("retryable").asBoolean(), e.retryable(), text);
                        assertTrue(e.statusCode().isEmpty(), text + ": no request, so no status");
                        // The words alone: the text may be a visitor's, and the message gets logged.
                        assertEquals(expect.get("message").asText(), e.getMessage(), text);
                    }
                }
            }
            if (http.calls.size() != expect.get("requests").asInt()) {
                problems.add("'" + text + "' was sent: " + http.calls);
            }
        }
        assertEquals(List.of(), problems);
    }

    // Refusing an address the API takes would be far worse than sending text it refuses.
    @Test
    void everySpellingOfAnAddressTheApiTakesIsStillSent() {
        List<String> addresses = new ArrayList<>(List.of(
                "8.8.8.8", "1.0.0.1", "223.255.255.254", "100.128.0.1",
                "2606:4700:4700::1111", "2606:4700:4700:0:0:0:0:1111",
                "2606:4700:4700:0000:0000:0000:0000:1111", "2A00:1450:4001:080B::200E",
                "2606:4700:4700:1:2:3:4::", "2606:4700::1.2.3.4", "64:ff9b::8.8.8.8",
                "::ffff:8.8.8.8", "::FFFF:808:808", "0:0:0:0:0:ffff:8.8.8.8",
                "2606:4700:4700::1111%eth0", "2606:4700:4700::1111%12", "::ffff:8.8.8.8%eth0"));
        for (JsonNode spelled : data.get("ipv6Spellings")) {
            spelled.get("ips").forEach(s -> addresses.add(s.asText()));
        }
        for (JsonNode mapped : data.get("ipv4Mapped")) {
            addresses.add(mapped.get("ip").asText());
        }
        for (JsonNode c : data.get("lookup")) {
            addresses.add(c.get("body").get("ip").asText());
        }
        for (String address : addresses) {
            StubHttpClient http = StubHttpClient.echoing(Duration.ZERO);
            try (VPNDetection client = VPNDetection.builder().httpClient(http).retries(0).build()) {
                client.lookup(address);
                assertEquals(client.isBogon(address) ? 0 : 1, http.calls.size(), address);
            }
        }
    }

    // Its digits read as private space, and it is still no address: sent, not answered here.
    @Test
    void aBatchSendsAnIpv4LeadingZeroRatherThanAnsweringItAsPrivate() {
        StubHttpClient http = StubHttpClient.of(Map.of());
        try (VPNDetection client = VPNDetection.builder().httpClient(http).retries(0).build()) {
            BatchResult entry = client.lookupBatch(List.of("010.8.8.8")).get("010.8.8.8");

            assertEquals(List.of("010.8.8.8"), http.batchIps);
            assertTrue(entry.error().isPresent(), String.valueOf(entry));
        }
    }

    // A null is sent like any text that is no address. The other addresses are boarded before it is read,
    // so a throw there would leave every later lookup of one waiting for good.
    @Test
    void aBatchHoldingANullStillAnswersTheRest() {
        StubHttpClient http = StubHttpClient.of(Map.of("1.1.1.1",
                StubHttpClient.Route.ok("{\"ip\": \"1.1.1.1\", \"is_vpn\": false}")));
        try (VPNDetection client = VPNDetection.builder().httpClient(http).retries(0).build()) {
            BatchOptions options = new BatchOptions().userAgents(Map.of("1.1.1.1", "curl/8.0"));

            var batch = client.lookupBatch(Arrays.asList("1.1.1.1", null), options);

            assertTrue(batch.get("1.1.1.1").isSuccess(), String.valueOf(batch.get("1.1.1.1")));
            assertTrue(batch.get(null).error().isPresent(), String.valueOf(batch.get(null)));
        }
    }

    @Test
    void aBatchStillSendsSuchAnEntryAndHandsBackItsError() {
        StubHttpClient http = StubHttpClient.of(Map.of());
        try (VPNDetection client = VPNDetection.builder().httpClient(http).retries(0).build()) {
            BatchResult entry = client.lookupBatch(List.of("example.com")).get("example.com");

            assertFalse(entry.isSuccess());
            assertEquals(ErrorKind.BAD_REQUEST, entry.error().orElseThrow().kind());
            assertEquals(List.of("example.com"), http.batchIps);
        }
    }

    // A header selector hands the middleware whatever a visitor wrote.
    @Test
    void aMiddlewareFailsOpenOnASelectorsJunkWithNothingSent() {
        for (boolean failClosed : new boolean[] {false, true}) {
            StubHttpClient http = StubHttpClient.echoing(Duration.ZERO);
            try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
                Core<String> core = new Core<>(new Options<String>().client(client).failClosed(failClosed),
                        request -> request);
                for (String text : List.of("myip", "unknown", "203.0.113.9, 8.8.8.8", "8.8.8.8:443x")) {
                    Lookup lookup = core.evaluate(text);

                    assertEquals(ErrorKind.BAD_REQUEST, lookup.error().orElseThrow().kind(), text);
                    assertEquals(failClosed, lookup.isBlocked(), text);
                    assertTrue(lookup.result().isEmpty(), text);
                }
            }
            assertEquals(List.of(), http.calls);
        }
    }

    private static <T> T joined(Supplier<T> call) {
        try {
            return call.get();
        } catch (CompletionException e) {
            throw (VPNDetectionException) e.getCause();
        }
    }
}

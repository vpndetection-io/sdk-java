package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.vpndetection.middleware.Core;
import io.vpndetection.middleware.Lookup;
import io.vpndetection.middleware.Options;
import io.vpndetection.middleware.RequestView;
import io.vpndetection.middleware.Selectors;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/** A proxy can write a visitor's address with its port, and every selector may hand that over. */
class ForwardedPortTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static JsonNode section;
    private static ObjectNode body;

    @BeforeAll
    static void loadCorpus() throws IOException {
        JsonNode corpus = MAPPER.readTree(Path.of("testdata", "testdata.json").toFile());
        section = corpus.get("middleware").get("forwardedPort");
        for (JsonNode c : corpus.get("lookup")) {
            if ("required-only-not-vpn".equals(c.get("name").asText())) {
                body = (ObjectNode) c.get("body");
            }
        }
    }

    @Test
    void aFrameworkMayBracketTheAddressAndPortTogether() {
        String ip = "45.83.91.1";
        StubHttpClient http = StubHttpClient.of(Map.of(ip,
                StubHttpClient.Route.ok("{\"ip\":\"" + ip + "\",\"is_vpn\":true}")));
        try (VPNDetection client = VPNDetection.builder().apiKey("k").httpClient(http).retries(0).build()) {
            Core<String> core = new Core<>(new Options<String>().client(client)
                    .blockCondition(Map.of("is_vpn", true)), request -> request);
            Lookup found = core.evaluate("[" + ip + ":51234]");
            assertEquals(ip, found.ip().orElseThrow());
            assertEquals(1, http.calls.size());
            assertEquals("/" + ip, URI.create(http.calls.get(0)).getPath());
            assertTrue(found.isBlocked());
        }
    }

    @Test
    void corpusReadsAnAddressWrittenWithItsPort() {
        boolean isVpn = section.get("condition").get("is_vpn").asBoolean();
        // Every header holds the address, and so does the framework's own accessor.
        Selectors<String> selectors = new Selectors<>(
                request -> new RequestView(header -> request, () -> request));
        Map<String, Function<String, String>> readers = new LinkedHashMap<>();
        readers.put("default", null);
        readers.put("forwardedFor", selectors.forwardedFor(0));
        readers.put("header", selectors.header("X-Real-IP"));
        readers.put("own", request -> request);
        List<Executable> cases = new ArrayList<>();
        for (JsonNode c : section.get("cases")) {
            String asked = c.get("asked").asText();
            readers.forEach((reader, selector) -> cases.add(() -> {
                String what = c.get("name").asText() + " through " + reader;
                StubHttpClient http = answeringVpn();
                try (VPNDetection client = VPNDetection.builder().httpClient(http).retries(0).build()) {
                    Core<String> core = new Core<>(new Options<String>().client(client)
                            .blockCondition(Map.of("is_vpn", isVpn)).ipSelector(selector),
                            selectors.defaultSelector());

                    Lookup found = core.evaluate(c.get("address").asText());

                    assertEquals(section.get("expect").get("blocked").asBoolean(), found.isBlocked(), what);
                    assertEquals(section.get("expect").get("requests").asInt(), http.calls.size(),
                            what + " " + http.calls);
                    assertEquals(asked, URLDecoder.decode(URI.create(http.calls.get(0)).getRawPath().substring(1),
                            StandardCharsets.UTF_8), what);
                    assertEquals(asked, found.ip().orElseThrow(), what);
                }
            }));
        }
        assertAll(cases);
    }

    @Test
    void corpusReadsAPrivateAddressWrittenWithItsPort() {
        JsonNode expected = section.get("private");
        StubHttpClient http = answeringVpn();
        List<String> warnings = new ArrayList<>();
        try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
            Core<String> core = new Core<>(new Options<String>().client(client).onWarn(warnings::add),
                    request -> request);

            Lookup found = core.evaluate(expected.get("address").asText());

            assertEquals(expected.get("names").asText(), found.ip().orElseThrow());
            assertEquals(expected.get("requests").asInt(), http.calls.size(), http.calls.toString());
            assertEquals(expected.get("warnings").asInt(), warnings.size(), warnings.toString());
            assertTrue(warnings.get(0).contains(expected.get("names").asText() + ", which is not a public address"),
                    warnings.get(0));
        }
    }

    // What is not an address and its port stays as it stands, however long it is. The client itself
    // still refuses an address with a port, since only a proxy writes one.
    @Test
    void onlyTheMiddlewareReadsAnAddressAndItsPortApart() {
        StubHttpClient http = answeringVpn();
        try (VPNDetection client = VPNDetection.builder().httpClient(http).retries(0).build()) {
            Core<String> core = new Core<>(new Options<String>().client(client).onWarn(warning -> { }),
                    request -> request);
            assertEquals("45.83.91.1", core.evaluate(" 45.83.91.1:443 ").ip().orElseThrow());
            String huge = "1".repeat(1 << 20);
            for (String text : List.of("example.com:80", "8.8.8.8:123456", "8.8.8.8:", "8.8.8.8:8a",
                    "8.8.8.8:\u0663", "[2001:4860:4860::8888]:", "[2001:4860:4860::8888]443",
                    "[2001:4860:4860::8888", "[8.8.8.8]:443", "[]", huge + ":80", "[" + huge + ":]:80")) {
                assertEquals(text, core.evaluate(text).ip().orElseThrow());
            }
            for (String ported : List.of("45.83.91.1:443", "[2001:4860:4860::8888]:443")) {
                VPNDetectionException refused =
                        assertThrows(VPNDetectionException.class, () -> client.lookup(ported), ported);
                assertEquals(ErrorKind.BAD_REQUEST, refused.kind(), ported);
            }
        }
    }

    // A complete answer that says VPN, for whichever address is asked about.
    private static StubHttpClient answeringVpn() {
        return StubHttpClient.responding(ip -> StubHttpClient.Route.ok(
                body.deepCopy().put("ip", ip).put("is_vpn", true).toString()));
    }
}

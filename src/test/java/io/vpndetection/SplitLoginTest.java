package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.vpndetection.middleware.Core;
import io.vpndetection.middleware.Options;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * A password holding a raw /, ? or # ends a base URL's host early, so the key would go to what is left
 * of it, and the sign-in link would repeat the rest.
 */
class SplitLoginTest {
    @Test
    void aBaseUrlWithAnAtPastItsHostIsRefused() throws IOException {
        JsonNode section = new ObjectMapper().readTree(Path.of("testdata", "testdata.json").toFile())
                .get("baseUrlLogin");
        List<String> refused = new ArrayList<>();
        section.get("refused").forEach(url -> refused.add(url.asText()));
        // An @ past the host is refused wherever it sits, a later path segment's included.
        refused.addAll(List.of("https://proxy.example.test/v1/@edge", "https://alice:123@proxy.example.test/@456",
                "https://proxy.example.test/v1?to=@x", "https://proxy.example.test/v1#@x"));
        List<Executable> cases = new ArrayList<>();
        for (String url : refused) {
            cases.add(() -> {
                // The client's builder, and a middleware built from options: both refuse at start.
                for (Executable build : List.<Executable>of(() -> VPNDetection.builder().baseUrl(url),
                        () -> new Core<>(new Options<String>().apiKey("k").baseUrl(url), request -> request))) {
                    IllegalArgumentException e = assertThrows(IllegalArgumentException.class, build, url);
                    for (String part : List.of("alice", "123", "456", "12/3", "api.vpndetection.io", "edge")) {
                        assertFalse(e.getMessage().contains(part), url + ": " + e.getMessage());
                    }
                    assertTrue(e.getMessage().contains("%40"), e.getMessage());
                    assertNull(e.getCause(), "a cause would quote the URL");
                }
            });
        }
        for (JsonNode url : section.get("accepted")) {
            cases.add(() -> VPNDetection.builder().baseUrl(url.asText()).build().close());
        }
        assertAll(cases);
    }
}

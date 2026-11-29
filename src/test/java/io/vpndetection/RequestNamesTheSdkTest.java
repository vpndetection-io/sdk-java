package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The {@code User-Agent} every request carries, read by a real local origin: the API's, OAuth's and
 * object storage's transfer alike. Through 6.13.0 each sent the JDK's own {@code
 * Java-http-client/<runtime>}, so nothing could count this library's traffic or tell which versions
 * were still in use.
 */
class RequestNamesTheSdkTest {
    private static final byte[] BLOB = "dataset".getBytes(StandardCharsets.UTF_8);
    private final Map<String, String> agents = new ConcurrentHashMap<>();
    private HttpServer server;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", this::answer);
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void everyRequestNamesTheLibraryAndItsVersion() throws IOException {
        Matcher pom = Pattern.compile("<artifactId>vpndetection</artifactId>\\s*<version>([^<]+)</version>")
                .matcher(Files.readString(Path.of("pom.xml")));
        assertTrue(pom.find(), "pom.xml names no version");
        String expected = "vpndetection-java/" + pom.group(1);

        VPNDetection client = client(null);
        client.lookup("1.1.1.1");
        client.myIp();
        client.lookupBatch(List.of("8.8.8.8", "9.9.9.9"));
        reads(client::myEntitlement);
        reads(() -> client.database().list());
        reads(() -> client.oauth().metadata());
        assertEquals(BLOB.length, client.database().downloadBytes("bogon_asn_v1", DatabaseFormat.CSVGZ).length);

        for (String path : List.of("/1.1.1.1", "/myip", "/batch", "/api/v1/entitlement", "/api/v1/database/list",
                "/.well-known/oauth-authorization-server", "/api/v1/database/download", "/blob")) {
            assertEquals(expected, agents.get(path), path);
        }
    }

    // A caller's own HttpClient is wrapped, so a program that puts its name first in a transport it
    // passes sees the library's name already on the request.
    @Test
    void aSuppliedHttpClientSeesTheNameToo() {
        client(HttpClient.newHttpClient()).lookup("1.1.1.1");

        assertTrue(agents.get("/1.1.1.1").startsWith("vpndetection-java/"), agents.get("/1.1.1.1"));
    }

    private VPNDetection client(HttpClient http) {
        VPNDetection.Builder builder = VPNDetection.builder()
                .baseUrl("http://127.0.0.1:" + server.getAddress().getPort())
                .retries(0)
                .cacheEnabled(false)
                .requestTimeout(Duration.ofSeconds(10));
        return (http == null ? builder : builder.httpClient(http)).build();
    }

    // The request is what is under test, so an answer the call cannot read is no failure here.
    private static void reads(Runnable call) {
        try {
            call.run();
        } catch (VPNDetectionException expected) {
            // the origin answers these with something the call refuses
        }
    }

    private void answer(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        agents.put(path, String.valueOf(exchange.getRequestHeaders().getFirst("User-Agent")));
        String body = switch (path) {
            case "/batch" -> "{\"results\": {\"8.8.8.8\": {\"ip\": \"8.8.8.8\", \"is_vpn\": false},"
                    + " \"9.9.9.9\": {\"ip\": \"9.9.9.9\", \"is_vpn\": false}}, \"errors\": {}}";
            case "/blob" -> null;
            case "/api/v1/database/download" -> "";
            default -> "{\"ip\": \"1.1.1.1\", \"is_vpn\": true}";
        };
        exchange.getResponseHeaders().add("content-type", "application/json");
        try {
            if (path.equals("/blob")) {
                exchange.sendResponseHeaders(200, BLOB.length);
                exchange.getResponseBody().write(BLOB);
            } else if (path.equals("/api/v1/database/download")) {
                exchange.getResponseHeaders().add("Location",
                        "http://127.0.0.1:" + server.getAddress().getPort() + "/blob");
                exchange.sendResponseHeaders(302, -1);
            } else {
                byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
            }
        } finally {
            exchange.close();
        }
    }
}

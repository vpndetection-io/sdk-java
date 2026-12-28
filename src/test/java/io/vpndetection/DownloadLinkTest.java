package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * A download link carries the signature that opens the file, so no failure may print it: not in a
 * message, and not in a cause that a logged stack trace would show.
 */
class DownloadLinkTest {
    private static final String QUERY = "?X-Amz-Credential=SECRETCRED&X-Amz-Signature=SECRETSIG";

    @TempDir
    Path dir;

    @Test
    void noFailureToFetchALinkPrintsItsQuery() throws IOException {
        int closed;
        try (ServerSocket socket = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
            closed = socket.getLocalPort();
        }
        List<String> problems = new ArrayList<>();
        for (String link : List.of("http://127.0.0.1:" + closed + "/f.csv", "https://127.0.0.1:" + closed + "/f.csv",
                "http:///f.csv", "http://127.0.0.1:99999/f.csv", "/f.csv", "ftp://127.0.0.1/f.csv",
                "http://127.0.0.1/a file.csv")) {
            HttpServer api = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            api.createContext("/", exchange -> {
                exchange.getResponseHeaders().add("Location", link + QUERY);
                exchange.sendResponseHeaders(302, -1);
                exchange.close();
            });
            api.start();
            try (VPNDetection client = VPNDetection.builder()
                    .baseUrl("http://127.0.0.1:" + api.getAddress().getPort())
                    .retries(0)
                    .build()) {
                check(problems, link, () -> client.database().downloadBytes("vpn", DatabaseFormat.CSVGZ));
                check(problems, link,
                        () -> client.database().download("vpn", DatabaseFormat.CSVGZ, dir.resolve("vpn.csv.gz")));
            } finally {
                api.stop(0);
            }
        }
        assertEquals(List.of(), problems);
    }

    // Only a whole http or https link is handed back: anything less is an answer the client cannot
    // read, retried as an empty one is, and never quoted.
    @Test
    void aLinkThatIsNoWholeUrlIsNeverHandedBack() {
        for (String link : List.of("/dl/x", "//storage.test/x", "x", "http:x", "http:/storage.test/x", "http:///x",
                "http://:80/x", "file:///x", "ftp://storage.test/x", "http://storage.test:99999/x")) {
            StubHttpClient http = redirecting(link + QUERY);
            try (VPNDetection client = VPNDetection.builder().httpClient(http).retries(1).build()) {
                VPNDetectionException e = assertThrows(VPNDetectionException.class,
                        () -> client.database().downloadUrl("vpn", DatabaseFormat.CSVGZ), link);

                assertEquals(ErrorKind.SERVER_ERROR, e.kind(), link);
                assertEquals(302, e.statusCode().orElseThrow(), link);
                assertEquals(2, http.calls.size(), link + ": retried as an empty one is");
                StringWriter trace = new StringWriter();
                e.printStackTrace(new PrintWriter(trace));
                assertFalse(trace.toString().contains("SECRET"), trace.toString());
            }
        }
    }

    @Test
    void aWholeLinkIsHandedBackAsServed() {
        for (String link : List.of("http://storage.test/x", "HTTPS://storage.test/x", "http://[::1]:9000/x",
                "http://minio_storage:9000/x", "https://my_bucket.storage.test/a|b c")) {
            try (VPNDetection client = VPNDetection.builder().httpClient(redirecting(link + QUERY)).build()) {
                assertEquals(link + QUERY, client.database().downloadUrl("vpn", DatabaseFormat.CSVGZ));
            }
        }
    }

    private static StubHttpClient redirecting(String link) {
        return StubHttpClient.responding(
                path -> new StubHttpClient.Route(302, "", Map.of("Location", link)));
    }

    private static void check(List<String> problems, String link, Runnable download) {
        try {
            download.run();
            problems.add(link + ": downloaded");
        } catch (RuntimeException e) {
            StringWriter trace = new StringWriter();
            e.printStackTrace(new PrintWriter(trace));
            if (!(e instanceof VPNDetectionException)) {
                problems.add(link + ": " + e.getClass().getSimpleName());
            }
            if (trace.toString().contains("SECRET")) {
                problems.add(link + ": the query is printed");
            }
        }
    }
}

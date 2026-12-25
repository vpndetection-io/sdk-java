package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertEquals;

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

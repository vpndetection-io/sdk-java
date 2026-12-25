package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The corpus's {@code retryAfter} and {@code unreadable} tables, each served as a real response by a
 * local origin and asked for with one retry.
 */
class CorpusAnswersTest {
    private static JsonNode data;

    private final AtomicInteger requests = new AtomicInteger();
    private HttpServer origin;
    private VPNDetection client;
    private int status;
    private String body;
    private String retryAfter;

    @BeforeAll
    static void loadCorpus() throws IOException {
        data = new ObjectMapper().readTree(Path.of("testdata", "testdata.json").toFile());
    }

    @BeforeEach
    void start() throws IOException {
        origin = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        origin.createContext("/", exchange -> {
            requests.incrementAndGet();
            exchange.getResponseHeaders().add("content-type", "application/json");
            if (retryAfter != null) {
                exchange.getResponseHeaders().add("Retry-After", retryAfter);
            }
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        origin.start();
        client = VPNDetection.builder()
                .baseUrl("http://127.0.0.1:" + origin.getAddress().getPort())
                .cacheEnabled(false)
                .retries(1)
                .build();
    }

    @AfterEach
    void stop() {
        client.close();
        origin.stop(0);
    }

    @Test
    void retryAfterIsReadAsTheCorpusSays() {
        JsonNode section = data.get("retryAfter");
        status = section.get("status").asInt();
        body = section.get("body").toString();
        List<String> problems = new ArrayList<>();
        for (JsonNode c : section.get("cases")) {
            retryAfter = c.get("value").asText();
            boolean quota = c.get("expect").asText().equals("quota");
            String want = (quota ? ErrorKind.QUOTA_EXCEEDED : ErrorKind.RATE_LIMITED) + " after "
                    + (quota ? 1 : 2);
            requests.set(0);
            // Far under any time a header here gives, and far over the one backoff a retry waits.
            String got = assertTimeoutPreemptively(Duration.ofSeconds(5),
                    () -> outcome() + " after " + requests.get(), "retryAfter/" + retryAfter);
            if (!got.equals(want)) {
                problems.add("retryAfter/" + retryAfter + ": " + got + ", want " + want);
            }
        }
        assertEquals(List.of(), problems);
    }

    @Test
    void anAnswerThatCannotBeReadIsARetriedServerError() {
        JsonNode section = data.get("unreadable");
        status = section.get("status").asInt();
        List<String> problems = new ArrayList<>();
        for (JsonNode control : section.get("controls")) {
            body = control.get("text").asText();
            String got = outcome();
            if (!got.equals("answered")) {
                problems.add("unreadable/" + control.get("name").asText() + ": " + got + ", want an answer");
            }
        }
        for (JsonNode c : section.get("cases")) {
            body = c.get("text").asText();
            requests.set(0);
            String got = outcome() + " after " + requests.get();
            if (!got.equals("SERVER_ERROR " + status + " after 2")) {
                problems.add("unreadable/" + c.get("name").asText() + ": " + got + ", want server_error");
            }
        }
        assertEquals(List.of(), problems);
    }

    // "answered", or the failure's kind, with the status of an answer that could not be read.
    private String outcome() {
        try {
            client.lookup("8.8.8.8");
            return "answered";
        } catch (VPNDetectionException e) {
            boolean unread = e.kind() == ErrorKind.SERVER_ERROR && e.retryable();
            return e.kind() + (unread ? " " + e.statusCode().orElse(null) : "");
        } catch (RuntimeException e) {
            return e.getClass().getSimpleName();
        }
    }
}

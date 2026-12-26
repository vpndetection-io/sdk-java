package io.vpndetection;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** An interrupt ends a batch's wait, as it ends a lookup's. */
class BatchInterruptTest {
    @Test
    void anInterruptedBatchReturnsWithTheUnansweredAddressesFailed() throws InterruptedException {
        StubHttpClient stub = StubHttpClient.gated(ip -> StubHttpClient.Route.ok(
                "{\"ip\": \"" + ip + "\", \"is_vpn\": false}"));
        AtomicReference<LinkedHashMap<String, BatchResult>> out = new AtomicReference<>();
        AtomicBoolean interrupted = new AtomicBoolean();
        try (VPNDetection client = VPNDetection.builder().httpClient(stub).retries(0).build()) {
            Thread caller = new Thread(() -> {
                out.set(client.lookupBatch(List.of("8.8.8.8", "1.1.1.1", "10.0.0.1")));
                interrupted.set(Thread.currentThread().isInterrupted());
            });
            caller.start();
            stub.awaitArrivals(1);
            caller.interrupt();
            caller.join(5000);
            boolean stillWaiting = caller.isAlive();
            stub.release();
            assertFalse(stillWaiting, "the batch ignored the interrupt");
            assertTrue(interrupted.get(), "the interrupt is left set");
            assertEquals(ErrorKind.NETWORK, out.get().get("8.8.8.8").error().orElseThrow().kind());
            assertEquals(ErrorKind.NETWORK, out.get().get("1.1.1.1").error().orElseThrow().kind());
            assertTrue(out.get().get("10.0.0.1").isSuccess(), "a bogon needed no request");
        }
    }
}

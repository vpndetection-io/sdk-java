package io.vpndetection;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class BaseUrlTest {
    // Built, each of these made a client whose every call threw the JDK's own
    // "invalid URI scheme null", out of an SDK that wraps every other failure.
    @Test
    void aBaseUrlThatIsNoHttpOrHttpsUrlIsRefusedWhereItIsSet() {
        for (String bad : List.of("", "   ", "api.vpndetection.io", "//api.vpndetection.io", "/api",
                "ftp://api.vpndetection.io", "mailto:support@vpndetection.io", "http://", "https:///api",
                "http://[::1", "http://my_service:8080", "/", "http://localhost:80800")) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> VPNDetection.builder().baseUrl(bad), "'" + bad + "'");
            assertFalse(e.getMessage().contains("scheme null"), e.getMessage());
        }
    }

    @Test
    void anHttpOrHttpsUrlWithAHostIsAccepted() {
        for (String good : List.of("http://127.0.0.1:8080", "HTTPS://api.vpndetection.io/",
                "http://[::1]:8080/prefix", "https://staging.vpndetection.io", "https://staging.vpndetection.io//")) {
            VPNDetection.builder().baseUrl(good).build().close();
        }
    }

    // A URL may carry a login, and a message lands in logs.
    @Test
    void theRefusalNeverQuotesTheUrl() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> VPNDetection.builder().baseUrl("ftp://user:hunter2@example.com"));
        assertFalse(e.getMessage().contains("hunter2"), e.getMessage());
    }

    // The JDK's own message quotes the whole text, a login in it too, so it is no cause of ours.
    @Test
    void aBaseUrlThatCannotBeReadKeepsItsLoginOutOfTheError() {
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> VPNDetection.builder().baseUrl("https://user:hunter 2@proxy.example.com"));
        for (Throwable cause = refused; cause != null; cause = cause.getCause()) {
            assertFalse(cause.getMessage().contains("hunter"), cause.getMessage());
        }
    }
}

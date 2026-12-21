# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java) VPNDetection Java Client Library

[![Maven Central](https://img.shields.io/maven-central/v/io.vpndetection/vpndetection.svg)](https://central.sonatype.com/artifact/io.vpndetection/vpndetection)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

The official Java client library for the [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java) API.

It tells you whether an IP address is a VPN, residential proxy, Tor node, relay or hosting server.

## Getting Started

```xml
<dependency>
    <groupId>io.vpndetection</groupId>
    <artifactId>vpndetection</artifactId>
    <version>7.1.0</version>
</dependency>
```

```groovy
implementation 'io.vpndetection:vpndetection:7.1.0'
```

Requires Java 17 or newer. HTTP is the JDK's own `java.net.http.HttpClient`, so there is no third-party HTTP stack to reconcile with yours.

## Usage

**Start with a free API key**, no card needed: create one in the [console](https://app.vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java) and pass it in. A free key returns the core fields on its organization's quota: `ip`, `is_bogon`, `is_vpn`, Tor and relay detection with their detail, `is_anycast`, `hostname`, `location` to the country and `asn` with the AS's country and RPKI status (its type not). Past the quota, each lookup raises `QUOTA_EXCEEDED` until the quota resets (see "Errors"). A paid plan answers more fields, at the volume you need ([pricing](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java)). This library reads `is_anycast`, `hostname` and the AS's country and RPKI status from 7.0.0, and an answer without the AS's type too.

```java
import io.vpndetection.ErrorKind;
import io.vpndetection.Result;
import io.vpndetection.VPNDetection;
import io.vpndetection.VPNDetectionException;

VPNDetection client = VPNDetection.builder()
        .apiKey(System.getenv("VPNDETECTION_API_KEY"))
        .build();

try {
    Result result = client.lookup("45.83.91.1");
    System.out.println(result.isVpn().orElse(false));            // true
    System.out.println(result.location().get().getCountry());    // the ISO 3166 country code
    System.out.println(result.asn().get().getName());            // who runs the announcing network
} catch (VPNDetectionException e) {
    if (e.kind() == ErrorKind.QUOTA_EXCEEDED) {
        // Your organization's quota is spent: retrying cannot help until the quota resets.
    }
}
```

Build the client once and keep it. It owns a connection pool, a cache and a thread pool, and it is thread safe.

### On a paid plan

A paid plan answers more fields, each plan its own set ([pricing](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java)): `is_hosting`, `is_cdn` and the four proxy flags as well (from 7.1.0, `is_ispproxy` and its `ispproxy` detail too: a proxy server in a datacenter, on address space an internet service provider registers or announces), the AS's type, and the provider (its ID and its name), confidence and last-seen detail behind each flag; and, read from 7.0.0, `is_bot`, `bot` (whose bot uses the address, what it does and whether its operator vouches for it), `is_carrier`, `is_satellite`, `is_ssh`, `is_smtp`, `is_web`, `is_dns_resolver` and `is_bittorrent` with the detail behind each, the location's region, city, postal code and coordinates, and the address's `company` and `abuse` contact. A field your plan does not answer is absent from the answer.

```java
Result result = client.lookup("45.83.91.1");
System.out.println(result.isVpn().orElse(false));            // true
System.out.println(result.isHosting());                      // Optional[true], on a plan that answers it
System.out.println(result.vpn().get().getProvider());        // "nordvpn", on a plan that answers it
```

### Your own address

```java
Result result = client.myIp();
System.out.println(result.ip());   // the address we saw this call come from
```

Same answer `lookup` would give for that address, and the same cost against your organization's quota. It is deliberately not cached: which address you are is the whole question, and a machine that moves between networks would otherwise be told where it used to be.

### Your plan and usage

```java
Entitlement acct = client.myEntitlement();
System.out.println(acct.getPlan().getName());        // the plan's name, what to show (from 7.0.0)
System.out.println(acct.getPlan().getKey());         // the plan's key, what to compare against
System.out.println(acct.getUsage().getRequests());  // 580
System.out.println(acct.getUsage().getWindowEnd()); // when the quota resets
```

Usage counts against your organization's quota, from `getWindowStart()` to `getWindowEnd()`: the same number a lookup is gated on. `getHardLimit()` is where answers stop (on the free plan, the quota); `null` means never, the normal state of a paid plan with no overage cap, which is not the same as zero.

From 7.0.0, show `getName()` and compare against `getKey()`: a plan's name can change, and its key never does.

`myIpAsync()` and `myEntitlementAsync()` return a `CompletableFuture` of the same thing.

### Batch lookup

Look up as many addresses as you like in one call. Bogons and cached answers are handled locally, and everything else goes to the batch endpoint in chunks of up to 1000 addresses, in parallel. The batch endpoint needs a paid plan:

```java
var results = client.lookupBatch(List.of("45.83.91.1", "8.8.8.8", "1.1.1.1"));

for (var entry : results.entrySet()) {
    if (!entry.getValue().isSuccess()) {
        System.err.println(entry.getKey() + ": " + entry.getValue().error().get().getMessage());
        continue;
    }
    System.out.println(entry.getKey() + ": " + entry.getValue().orElseThrow().isVpn().orElse(false));
}
```

Results are keyed by address, in the order you first listed each one, so duplicates in your list collapse into a single entry and one address failing never loses the rest: it carries its error as its value, with the status the API would have given that address on its own.

How many chunks are in flight at once, how many times a failed chunk is retried, and how long each attempt may take are configurable per call:

```java
var results = client.lookupBatch(manyIps,
        new BatchOptions().concurrency(4).retries(4).requestTimeout(Duration.ofSeconds(10)));
```

There are `CompletableFuture` variants of both, for when you would rather not block:

```java
client.lookupAsync("45.83.91.1").thenAccept(r -> System.out.println(r.isVpn().orElse(false)));
client.lookupBatchAsync(manyIps).thenAccept(results -> System.out.println(results.size()));
```

### A visitor's user agent

From 7.0.0, pass the `User-Agent` of the request you are deciding on, and on a plan that answers it, the answer says whose bot it names and whether this address bears that out, so a real crawler can be told from one forging its agent:

```java
Result result = client.lookup(ip, new LookupOptions().userAgent(request.getHeader("User-Agent")));
if (result.userAgent().map(UserAgentVerdict::getVerdict).orElse(null) == UserAgentVerdict.VerdictEnum.VERIFIED) {
    // Googlebot, from one of Google's own addresses.
}

Map<String, BatchResult> results = client.lookupBatch(ips, new BatchOptions().userAgents(Map.of(
        "66.249.66.1", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")));
```

The verdict is `VERIFIED`, `SPOOFED`, `UNVERIFIABLE` or `NOT_BOT`. `userAgent` works on `myIp` too, and on a batch it is every address's agent except one `userAgents` names. An empty agent sends none, and `userAgent()` is empty on a free key, which leaves it out, and for a private or reserved address. An answer for an address and an agent is cached apart from that address's plain answer.

### Caching

Answers are cached by default, so repeat lookups of the same address are free:

```java
VPNDetection client = VPNDetection.builder()
        .apiKey(System.getenv("VPNDETECTION_API_KEY"))
        .build();

Result result = client.lookup("45.83.91.1");
System.out.println(result.isVpn().orElse(false));   // true, API request

Result result2 = client.lookup("45.83.91.1");
System.out.println(result2.isVpn().orElse(false));  // true, no API request, result was cached
```

You can change the default cache variables (max size, TTL, etc) on initialization, or even disable it:

```java
VPNDetection client = VPNDetection.builder()
        .apiKey(System.getenv("VPNDETECTION_API_KEY"))
        .cacheSize(50_000)
        .cacheTtl(Duration.ofHours(6))
        .build();

VPNDetection clientNoCache = VPNDetection.builder()
        .apiKey(System.getenv("VPNDETECTION_API_KEY"))
        .cacheEnabled(false)
        .build();
```

From 7.0.0, an answer whose `capReached()` is true (none is today) is cached for a minute at most, and each lookup it answers from the cache raises the `CappedAnswerException` again.

### Private and reserved addresses

Private, loopback, link-local, documentation and multicast addresses (and their IPv6 equivalents, including the 6to4 and Teredo ranges) can never be VPN or proxy infrastructure. The library answers them locally, so they cost no request and no quota:

```java
Result result = client.lookup("192.168.1.1");
result.isBogon();   // true, answered locally with no request
result.isVpn();     // Optional[false]
```

The check is available on the client, which is handy when your inputs are addresses anyway:

```java
client.isBogon("10.0.0.1");    // true
client.isBogon("8.8.8.8");     // false
```

It is also available on its own, if you want it without a client:

```java
import static io.vpndetection.Bogon.isBogon;

isBogon("10.0.0.1");    // true
```

### Errors

Failures throw a `VPNDetectionException` carrying a `kind()` and a `retryable()` flag. It is unchecked, so it travels through a stream or a future without being wrapped first:

```java
import io.vpndetection.VPNDetectionException;

try {
    client.lookup("1.1.1.1");
} catch (VPNDetectionException e) {
    System.err.println(e.kind() + " " + e.retryable());
}
```

`kind()` is one of `BAD_REQUEST`, `UNAUTHORIZED`, `FORBIDDEN`, `RATE_LIMITED`, `QUOTA_EXCEEDED`, `SERVER_ERROR` or `NETWORK`. `statusCode()` and `retryAfter()` are empty when the request produced no response or no `Retry-After`, and `result()` is empty unless the answer's `capReached()` was true, a `CappedAnswerException` (below).

Note that `RATE_LIMITED` and `QUOTA_EXCEEDED` both arrive as HTTP 429 and are not the same thing. A rate limit is when the API faces extreme traffic bursts and so retrying later works; but a spent quota lasts until the quota resets (or, for a paid key's overage cap, until it is raised). The library retries rate limits for you, but not a spent quota: it is a 429 without `Retry-After`, sent once, and the error carries the API's message.

### A capped answer raises

The API answers a spent quota with a 429, raised as `QUOTA_EXCEEDED`. From 7.0.0, an answer whose `capReached()` is true (none is today) raises too, instead of returning, so an integration never runs on without the fields it was built on and nobody notices. The error is a `CappedAnswerException`, a `VPNDetectionException` of kind `QUOTA_EXCEEDED` with status 200 that is never retried, and it carries the answer as `result()`:

```java
try {
    Result result = client.lookup("45.83.91.1");
} catch (CappedAnswerException e) {
    // e.kind() == ErrorKind.QUOTA_EXCEEDED, e.retryable() is false
    Result answer = e.result().get();   // the answer it carried
}
```

`myIp()` raises the same way, and so does each lookup of a cached answer of that kind. In a batch, the entry for such an address is that error as its value (`entry.error()`, or `orElseThrow()`), as a failing address's is, and the batch still returns; an address the API answers with a 429 carries its own `QUOTA_EXCEEDED` there too. A `catch (VPNDetectionException e)` still catches it, with the same kind, status and `result()`; any other `QUOTA_EXCEEDED`, a spent quota's 429, is a plain `VPNDetectionException` whose `result()` is empty. Catching the error is the one way to carry on: no option turns it off. A private address never carries the flag, so it never raises.

### Timeouts

Each attempt at an API call may take 30 seconds, response body included, before it fails as a retryable `NETWORK` error. Change it for the client, or for a single call:

```java
VPNDetection client = VPNDetection.builder()
        .apiKey(System.getenv("VPNDETECTION_API_KEY"))
        .requestTimeout(Duration.ofSeconds(5))
        .build();

Result result = client.lookup("45.83.91.1", new LookupOptions().requestTimeout(Duration.ofSeconds(2)));
```

The bound is per attempt, so a call that is retried can take longer in total. Database downloads are not bounded by it, since a large one can take minutes.

### Database downloads

If your key carries the `db.download` scope, the licensed databases are available through `client.database()`. A license covers a database family, and the IDs the transfers take come from its `getVersions()`. There are three ways to take one: to a file, as a time-limited link you transfer yourself, or as bytes.

```java
var databases = client.database().list();

// Streamed straight to disk, so nothing bigger than a chunk is ever held in memory.
long written = client.database().download(
        "vpn_ip_extended_v1", DatabaseFormat.MMDB, Path.of("vpn_ip_extended_v1.mmdb"));
String url = client.database().downloadUrl("vpn_ip_extended_v1", DatabaseFormat.MMDB);
byte[] raw = client.database().downloadBytes("cdn_ip_v1", DatabaseFormat.CSVGZ);
```

`downloadBytes` holds the whole file in memory, and the catalog runs from `cdn_ip_v1` at 10 KB to `resproxy_ip_90d_v1` at 1.79 GB, so use `download` for anything you have not measured.

From 6.12.0, each of the three takes a `DownloadOptions` naming the build a `database.updated` webhook names, so the file is the one whose `sha256` the webhook carries rather than whatever is live by the time you ask. Without it you get the live build. A build is kept 7 days, and one pruned since is a `BAD_REQUEST` with status 410:

```java
// dataset and build from a database.updated webhook's data
client.database().download(dataset, DatabaseFormat.MMDB, Path.of(dataset + ".mmdb"),
        new DownloadOptions().build(build));
```

### Sign in with OAuth (device flow)

A program running on the person's own machine can let them sign in with a browser and pick one of their API keys, instead of asking them to paste it:

```java
VPNDetection client = VPNDetection.builder()
        .apiKey(System.getenv("VPNDETECTION_API_KEY"))
        .build();

DeviceAuthorization device = client.oauth().deviceAuthorization("your-client-id",
        new DeviceAuthorizationOptions().scope("account.read apikeys.read apikeys.reveal"));
System.out.println("Open " + device.getVerificationUri() + " and enter " + device.getUserCode());

TokenResponse token = client.oauth().pollDeviceToken("your-client-id", device);
if (token.getApikey() == null) {
    throw new IllegalStateException("no API key came back: none was picked, or it cannot be shown again");
}
VPNDetection keyed = VPNDetection.builder().apiKey(token.getApikey()).build();
```

A denied sign-in throws `OauthAccessDeniedException` and a code that ran out `OauthExpiredTokenException`. `client.oauth().revoke("your-client-id", token.getRefreshToken())` signs the machine out again. Only a client we registered, such as our CLI, can use the device flow: an app of your own signs people in with the authorization code flow below.

### Sign in with OAuth (authorization code)

An app that can take a browser redirect signs the person in there instead, with a PKCE pair made for that one sign-in:

```java
VPNDetection client = VPNDetection.builder()
        .apiKey(System.getenv("VPNDETECTION_API_KEY"))
        .build();
String redirectUri = "http://127.0.0.1:8765/callback";
Pkce pkce = client.oauth().createPkce();

String url = client.oauth().authorizationUrl("your-client-id", redirectUri, pkce.challenge(),
        new AuthorizationUrlOptions().scope("apikeys.use").state("your-state"));
// Open url in the browser. Its redirect to redirectUri carries code and state.
TokenResponse token = client.oauth().exchangeAuthorizationCode("your-client-id", code, pkce.verifier(), redirectUri);
```

Check that `state` came back as you sent it before you exchange `code`, which works once. The client ID can also be the https URL of a client metadata document your app serves, and such an app is never handed a key, so `token.getApikey()` stays null.

### Register a client

An app with no client ID, and no client metadata document to use as one, registers itself, then signs in with the `client_id` it gets back as the client ID for `authorizationUrl` and `exchangeAuthorizationCode`:

```java
VPNDetection client = VPNDetection.builder()
        .apiKey(System.getenv("VPNDETECTION_API_KEY"))
        .build();
ClientRegistration registration = client.oauth().register(List.of("http://127.0.0.1:8765/callback"),
        new RegisterOptions().clientName("Your App"));
```

Each redirect URI must be https on a public host name, or http on a loopback address, which then matches any port. Nothing is kept until a person approves the client, so an app with no client ID saved can simply register again.

### Absent is not false

A free key leaves out `isHosting()`, `isCdn()` and the four proxy flags (from 7.0.0, `isBot()`, `bot()`, the seven network and service flags from `isCarrier()` to `isBittorrent()`, `company()`, `abuse()` and the location's finer fields too; from 7.1.0, `isIspproxy()` and `ispproxy()`), and of the detail behind each flag it answers only Tor's and relay's. From 7.0.0, `capReached()` is false on every answer the API serves; one that is true (none is today) raises instead of returning ("A capped answer raises"). Every member but `ip` is an `Optional`, where empty means "not in your plan" rather than "checked, and no". The one inside `asn()` is its type: `asn().get().getType()` is null on an answer without it (from 7.0.0).

From 7.0.0, `isVpn()` is an `Optional<Boolean>` too: empty means "not in this answer", never "not a VPN" (`result.raw().getIsVpn()` is null). A `blockCondition` on `is_vpn` is reported as a plan gap against an answer that leaves it out, as for any member.

```java
result.isHosting().orElse(false);   // when you only want the flag
result.isHosting().isEmpty();       // on a free key: not in your plan
result.isVpn().orElse(false);        // when you only want the flag (an Optional from 7.0.0)
result.capReached().orElse(false);   // false on every answer a call returns, since one that is true raises (from 7.0.0)
result.isBot().orElse(false);        // an automated client uses the address, on a plan that answers it (from 7.0.0)
result.bot().map(BotDetail::getVerified).orElse(false); // its operator vouches for it, on a plan that answers it (from 7.0.0)
```

### A value the API adds

From 7.0.0, a plan's tier, a database's standing and license type, a format and a download's outcome are each a class with a constant per value this release knows. A value the API adds later reads as itself rather than failing the call, so compare with `equals` and keep a fallback:

```java
if (Standing.LICENSED.equals(database.getStanding())) { /* download it */ }
database.getStanding().getValue();  // "licensed", as the API spells it
database.getStanding().isKnown();   // false for a value added after this release
Standing.known();                   // every value this release knows
```

A known value is its constant, so `==` against one still holds, but a `switch` on these no longer compiles.

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java)

## License

This project is licensed under the [MIT License](LICENSE).

# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java) VPNDetection Java Client Library

[![Maven Central](https://img.shields.io/maven-central/v/io.vpndetection/vpndetection.svg)](https://central.sonatype.com/artifact/io.vpndetection/vpndetection)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Decide about a visitor from Java: a VPN, a proxy, Tor, a relay or a server, with one thread-safe client and no HTTP library of its own. This is the official library for the [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java) API: give it the IP address a request came from, and it tells you what that person is behind, so your code can let them through or ask for more.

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

It runs on Java 17 and newer, over the JDK's own `java.net.http`, and brings Jackson and Caffeine with it. It needs Jackson 2.16 or newer, which Spring Boot 3.3 and newer manage; on an older Spring Boot, raise its `jackson-bom.version` property, or building the client throws `NoClassDefFoundError`.

The key is free and needs no card: make one in the [console](https://app.vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java) and put it in the environment.

```bash
export VPNDETECTION_API_KEY="YOUR_API_KEY"
```

Here is a payments service asking about a buyer before it charges the card:

```java
import io.vpndetection.Result;
import io.vpndetection.VPNDetection;
import io.vpndetection.VPNDetectionException;
import java.time.Duration;

public class PaymentCheck {
    enum Decision { ALLOW, ASK, HOLD, RECORD }

    private static final VPNDetection CLIENT = VPNDetection.builder()
            .apiKey(System.getenv("VPNDETECTION_API_KEY"))
            .requestTimeout(Duration.ofSeconds(2))   // a buyer is waiting
            .retries(0)
            .build();

    // oddOrder is your own judgment, such as a card from one country and a delivery to another
    static Decision beforeCharging(String ip, boolean oddOrder) {
        Result buyer;
        try {
            buyer = CLIENT.lookup(ip);
        } catch (VPNDetectionException e) {
            System.err.println("buyer not checked: " + e.kind());
            return Decision.RECORD;   // no answer: charge, and mark the payment unchecked
        }
        if (buyer.isRelay().orElse(false)) {
            return Decision.ALLOW;    // an iPhone on Private Relay, or an office gateway
        }
        if (buyer.isTor().orElse(false)) {
            return Decision.HOLD;     // a person reads the order first
        }
        if (buyer.isVpn().orElse(false)) {
            return oddOrder ? Decision.ASK : Decision.ALLOW;   // ask: 3-D Secure, then charge
        }
        return Decision.ALLOW;
    }

    public static void main(String[] args) {
        // An odd order, through a VPN server in New York
        System.out.println(beforeCharging("138.199.10.128", true));   // ASK
    }
}
```

A VPN alone stops nobody here, since plenty of paying customers use one. [Checkout](https://docs.vpndetection.io/guides/checkout?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java) shows what to weigh it with, and the [table of rules](https://docs.vpndetection.io/guides?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java) does the same for sign-ups and logins. Relays come first because many of their addresses are servers and some are flagged as proxies too, so a rule that reads those flags earlier turns iPhone users away. In a web app, check that the address you pass is the buyer's and not your load balancer's ([how to tell](https://docs.vpndetection.io/get-started/visitor-address?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java)).

The flags are methods on `Result`, and what stands behind a flag is an object with getters. `map` walks into one without a null check (`Location` and its neighbors are in `io.vpndetection.model`):

```java
String country = buyer.location().map(Location::getCountry).orElse("");    // US
String network = buyer.asn().map(Asn::getName).orElse("");                 // Datacamp Limited
String service = buyer.vpn().map(VpnDetail::getProviderName).orElse("");   // NordVPN, where your plan answers it
```

A residential or mobile proxy's object says how the address matched, in `getMatch()`. `ProxyDetail.MatchEnum.BLOCK` is for IPv6 alone: not this address but another in the same home or phone was in a proxy network in the last 7 days, and the rest of the object describes that block, which is weaker ground for refusing than the address itself.

## Empty means nobody checked

A flag is an `Optional<Boolean>`, so it has three states. `Optional.of(false)` says the address was checked and isn't one. `Optional.empty()` says your key's plan doesn't answer that question at all.

`orElse(false)` folds the two together, which is right for a flag your plan answers and a trap for any other. With a free key, `if (buyer.isResproxy().orElse(false))` compiles, passes review and never fires. The fields are fixed by the plan, so looking up any one public address tells you:

```java
if (client.lookup("8.8.8.8").isResproxy().isEmpty()) {
    throw new IllegalStateException("this key's plan has no is_resproxy, so the proxy rule can never fire");
}
```

Run this before you deploy, and not when the application starts, which would then depend on getting an answer. A private address is no good for it, since the library answers `10.0.0.1` by itself, with every field present and false. Inside an object the getters return plain values: `null` where your plan leaves one out (`location.getCity()` with a free key) or the flag is `false`, and an empty string where the value isn't known. [Which plan answers what](https://docs.vpndetection.io/get-started/plans-and-fields?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java) is in the docs, and a [paid plan](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java) adds servers, proxies and the name of the service.

## Keep one client

Build it when the application starts and share it. The hour of answers it remembers, its connections and its threads all live in that one object, so a client made for each request looks every visitor up again. It is `AutoCloseable`: `close()` stops the threads behind the async and batch calls, and since those are daemon threads, a program that never closes it still exits.

Virtual threads suit it. `lookup` blocks, and a thousand threads asking about one address at the same moment share a single request. `lookupAsync` and its siblings return a `CompletableFuture` and run, as batches do, on the client's own pool. On Java 21, `.executor(Executors.newVirtualThreadPerTaskExecutor())` on the builder gives them virtual threads too. Don't pass a small fixed pool there: `lookupBatchAsync` holds one of its threads while it waits for others, and with none left it waits forever.

An outbound proxy or a private certificate goes in as your own `HttpClient`, with `.httpClient(...)`. Leave its redirects off, which is the JDK's default, or the database downloads fail.

In Spring Boot, take the [starter](https://docs.vpndetection.io/sdks/spring-boot?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java) instead: it looks each request up before your controller runs.

## From CFML and BoxLang

Lucee and BoxLang run on the JVM, so a CFML page can use this library as it is. Lucee fetches it by its Maven coordinates, and one client in the `application` scope serves every request:

```cfml
application.vpndetection = createObject("java", "io.vpndetection.VPNDetection", {maven: ["io.vpndetection:vpndetection:7.1.0"]})
    .builder()
    .apiKey(server.system.environment.VPNDETECTION_API_KEY)
    .build();

buyer = application.vpndetection.lookup("45.83.91.1");
if (buyer.isVpn().orElse(false)) {
    // ask for a second step before the payment
}
```

In BoxLang, leave the third argument out and put the jars on the class path. Don't call the variable `client`, which is a scope of CFML's own. This was tried on Lucee 7.0 and BoxLang 1.20, and not on Adobe ColdFusion.

## When no answer comes

`VPNDetectionException` is unchecked, so the compiler won't remind you to catch it. Catch it where you decide, and log `e.kind()` as above, because a wrong key and a slow network look alike to the buyer and are different people's work.

| `e.kind()` | What happened | What to do |
| --- | --- | --- |
| `NETWORK` | no connection, or the timeout ran out | decide without an answer |
| `SERVER_ERROR` | the API failed | the same |
| `RATE_LIMITED` | too many lookups at once | the same; `e.retryAfter()` says how long it lasts |
| `QUOTA_EXCEEDED` | your organization's quota is used | tell whoever looks after the account, since no retry helps until it resets |
| `UNAUTHORIZED` | the key is wrong, revoked or expired | replace it |
| `FORBIDDEN` | the key may not do this, or may not be used from this server | edit it in the console |
| `BAD_REQUEST` | that wasn't an IP address, your plan has no batch calls, or the client is closed | fix the call or build a new client after `close()` |

The first three are what `e.retryable()` calls worth another try, and by default the client has already made two before you see one. The API's own words are in `e.getMessage()` and its status, where it answered at all, in `e.statusCode()`. [What a used-up quota looks like](https://docs.vpndetection.io/get-started/sdks?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java#when-your-quota-is-used) and [what to do without an answer](https://docs.vpndetection.io/get-started/production?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java), moment by moment, are in the docs. `CappedAnswerException`, for an answer marked as cut short, is a `QUOTA_EXCEEDED` that the same `catch` takes, though the API sends no such answer today.

## Go back over yesterday's payments

`lookupBatch` takes a list of any length and needs a paid plan. Give it more patience than the checkout has:

```java
List<String> addresses = Files.readAllLines(Path.of("payments.txt"));
Map<String, BatchResult> answers = client.lookupBatch(addresses,
        new BatchOptions().requestTimeout(Duration.ofSeconds(30)).retries(2));

answers.forEach((ip, answer) -> {
    if (answer.isSuccess()) {
        System.out.println(ip + "," + answer.orElseThrow().isVpn().orElse(false));
    } else {
        System.err.println(ip + " has no answer: " + answer.error().orElseThrow().kind());
    }
});
```

The map keeps your order and holds each address once. An address that failed carries its own exception, so a typo on line 40 costs you line 40, and a quota that runs out halfway still leaves you everything answered before it. Underneath, the list goes out in pieces of up to 1,000 addresses and 3 MB with eight in flight, which `.concurrency(4)` on the options lowers.

## Tell Googlebot from someone claiming to be it

Send the request's `User-Agent` along, and a plan that answers it says whether the address bears it out:

```java
Result caller = client.lookup(ip, new LookupOptions().userAgent(request.getHeader("User-Agent")));
boolean realCrawler = caller.userAgent()
        .filter(claim -> UserAgentVerdict.VerdictEnum.VERIFIED.equals(claim.getVerdict()))
        .isPresent();
```

The other verdicts are `SPOOFED`, `UNVERIFIABLE` and `NOT_BOT`, and [the crawler guide](https://docs.vpndetection.io/guides/verify-crawlers?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java) says what to do about each. The answer is kept for that address and that agent together, so each new agent is one more lookup. Send it only where crawlers matter. A batch takes a map of them by address, `new BatchOptions().userAgents(...)`.

## What the client does without being asked

| It | By default | On the builder |
| --- | --- | --- |
| remembers answers | an hour, for 10,000 addresses | `cacheTtl(Duration)`, `cacheSize(long)`, `cacheEnabled(false)` |
| tries again after a failure that may pass | twice, spaced out, or when `Retry-After` says | `retries(int)` |
| gives up on an attempt | after 30 seconds, reading the answer included | `requestTimeout(Duration)` |
| answers private and reserved addresses itself | always, using no quota | nothing to set |

`LookupOptions` and `BatchOptions` set the retries and the timeout for one call. `client.isBogon(ip)` is the private-address test alone, and `Bogon.isBogon(ip)` is the same without a client. If it is true of your visitors in production, you are looking up your own proxy.

## See what is left of the quota

```java
Entitlement account = client.myEntitlement();
EntitlementUsage usage = account.getUsage();
System.out.printf("%s: %d of %d lookups used, resets %s%n",
        account.getPlan().getName(), usage.getRequests(), usage.getQuota(), usage.getWindowEnd());
```

Lookups stop at `usage.getHardLimit()`, which is the quota itself on a free key, and `null` there means they don't stop. Show people `getPlan().getName()` and compare `getPlan().getKey()`, since a name can change and the key never does. The call is also a good smoke test for a new deployment: with the variable unset the client still builds, and this is what fails, as `UNAUTHORIZED`.

`client.myIp()` looks up the address your server calls from, which is the one to enter when you [tie the key to your servers](https://docs.vpndetection.io/api/auth?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java). Each call is a new lookup, since that answer is never kept.

## Keep a database file fresh

For a check with no network call, `client.database()` downloads the same data as files. Tor IP is open to every organization, so this runs with the key you have. Call it once a day:

```java
import io.vpndetection.DatabaseFormat;

static boolean refresh(DatabaseApi databases, String id, Path file) throws Exception {
    String published = databases.checksums(id, DatabaseFormat.MMDB).getSha256();
    if (Files.exists(file) && sha256(file).equals(published)) {
        return false;   // you have today's build
    }
    databases.download(id, DatabaseFormat.MMDB, file);
    return true;
}

static String sha256(Path file) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    try (InputStream in = Files.newInputStream(file)) {
        in.transferTo(new DigestOutputStream(OutputStream.nullOutputStream(), digest));
    }
    return HexFormat.of().formatHex(digest.digest());
}

refresh(client.database(), "tor_ip_v1", Path.of("tor_ip_v1.mmdb"));
```

`download` streams into `tor_ip_v1.mmdb.part`, checks that all of it came, then moves it over the old file in one step, so whatever has that file open never reads half a build. The client's timeout doesn't apply to it, since a large file takes minutes. Import `DatabaseFormat` by its full name as above, since `io.vpndetection.model` has a class called the same.

- `list()` names every database and what you hold of it: `getStanding()`, and the IDs to download in `getVersions()`. One you hold no license for is refused as `FORBIDDEN`, and you can [ask us to let you evaluate it](https://vpndetection.io/contact?purpose=evaluation&subject=Evaluation+license&utm_source=readme&utm_medium=referral&utm_campaign=sdk-java).
- `downloadUrl` gives a link that expires, for another program to fetch, and `downloadBytes` keeps the whole file in memory, which suits the small ones alone.
- `new DownloadOptions().build(...)` asks for the exact build a [webhook](https://docs.vpndetection.io/integrations/webhooks?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java) told you about. A build is kept for seven days, and is a `BAD_REQUEST` after that.

The key needs the *Download databases* permission. [Fetching files](https://docs.vpndetection.io/integrations/database-api?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java) covers the rest, and [the formats page](https://docs.vpndetection.io/database/formats?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java) how to open one.

## For apps that sign people in

`oauth()` lets the people who use your program sign in to VPNDetection themselves. None of its calls carries an API key, so a client made with `VPNDetection.create()` will do. The scopes and what a person sees are in [Keys and sign-in](https://docs.vpndetection.io/api/auth?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java).

### Sign in with OAuth (device flow)

Your program prints a code, and its user types it into a page of ours, approves and picks one of their keys, so nobody pastes a key into a terminal. This flow takes a client we registered, as our own CLI is, so an app of yours uses the next one.

```java
OauthApi oauth = VPNDetection.create().oauth();
DeviceAuthorization device = oauth.deviceAuthorization("your-client-id",
        new DeviceAuthorizationOptions().scope("account.read apikeys.read apikeys.reveal"));
System.out.println("Open " + device.getVerificationUri() + " and enter " + device.getUserCode());

TokenResponse token = oauth.pollDeviceToken("your-client-id", device);   // returns once they approve
if (token.getApikey() == null) {
    throw new IllegalStateException("signed in without a key: none was picked, or it can't be shown again");
}
VPNDetection theirs = VPNDetection.builder().apiKey(token.getApikey()).build();
```

`OauthAccessDeniedException` means they said no, and `OauthExpiredTokenException` that the code ran out first. `oauth.revoke("your-client-id", token.getRefreshToken())` signs the machine out.

### Sign in with OAuth (authorization code)

For an app a browser can come back to:

```java
OauthApi oauth = VPNDetection.create().oauth();
String redirectUri = "http://127.0.0.1:8765/callback";
Pkce pkce = oauth.createPkce();   // a new pair for each sign-in

String url = oauth.authorizationUrl("your-client-id", redirectUri, pkce.challenge(),
        new AuthorizationUrlOptions().scope("apikeys.use").state("your-state"));
// Send the browser to url. It returns to redirectUri with a code and your state.
TokenResponse token = oauth.exchangeAuthorizationCode("your-client-id", code, pkce.verifier(), redirectUri);
```

Go on only if `state` came back as you sent it. A `code` is good for one exchange. Your client ID can be an https address, if your app serves a client metadata document there, or the ID you get by registering below.

`token.getAccessToken()` opens our [MCP server](https://docs.vpndetection.io/integrations/mcp?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java), where lookups run on the key its owner picked. Your app never holds that key: `token.getApikey()` stays `null`, and `lookup` can't use the token.

### Register a client

With nowhere to serve that document, let your app ask for an ID to use in the two calls above:

```java
ClientRegistration app = VPNDetection.create().oauth().register(
        List.of("http://127.0.0.1:8765/callback"), new RegisterOptions().clientName("Your App"));
String clientId = app.getClientId();
```

Each redirect has to be https on a public host, or plain http to the person's own machine, on whichever port is free. Nothing is stored until a person approves your app, so registering again does no harm.

## Constants that are not enums

`Standing`, a user agent's `VerdictEnum`, a plan's `TierEnum` and a few more are classes with a constant for each value, so one the API gains later still reaches your code, where an enum would fail the whole call. Compare them with `equals`, keep a default branch, and expect `switch` not to compile. `getValue()` is the API's own spelling, and `isKnown()` is false for a value newer than your version of the library.

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-java)

## License

This project is licensed under the [MIT License](LICENSE).

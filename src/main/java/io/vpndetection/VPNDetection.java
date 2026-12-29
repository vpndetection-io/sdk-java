package io.vpndetection;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Expiry;
import com.github.benmanes.caffeine.cache.Ticker;

import io.vpndetection.api.EntitlementWireApi;
import io.vpndetection.api.LookupWireApi;
import io.vpndetection.internal.ApiClient;
import io.vpndetection.model.BatchLookupError;
import io.vpndetection.model.BatchLookupRequest;
import io.vpndetection.model.BatchLookupResponse;
import io.vpndetection.model.Entitlement;
import io.vpndetection.model.LookupResponse;

import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.ProxySelector;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

/**
 * A client for the VPNDetection API.
 *
 * <p>Build one with {@link #builder()} and keep it: it owns a connection pool, a cache and a
 * thread pool, all of which are wasted if it is rebuilt per request. It is thread safe.
 *
 * <p>The cache is per instance, so an answer is never shared between two clients holding different
 * API keys and therefore entitled to different fields.
 */
public final class VPNDetection implements AutoCloseable {
    public static final String DEFAULT_BASE_URL = "https://api.vpndetection.io";

    // The most addresses POST /batch takes in one call; a larger batch is sent in chunks of this
    // size.
    private static final int BATCH_MAX = 1000;

    // The longest body POST /batch reads: a longer one is refused whole, with a 413.
    private static final int BATCH_MAX_BYTES = 3 * 1024 * 1024;

    // A batch's body before any address is in it.
    private static final int BATCH_EMPTY_BYTES = "{\"ips\":[],\"user_agents\":{}}".length();

    // The shortest TTL a cache is built with: a millisecond, below which an answer is gone before a
    // repeat can ask for it.
    private static final Duration MIN_CACHE_TTL = Duration.ofMillis(1);

    private final ApiClient api;
    // The client's mapper, to size a batch with: getObjectMapper() hands out a new copy each time.
    private final ObjectMapper mapper;
    private final LookupWireApi lookupApi;
    private final EntitlementWireApi entitlementApi;
    private final DatabaseApi database;
    private final OauthApi oauth;
    // Keyed on the address and the user agent sent with it: an answer for an agent carries that
    // agent's verdict, so it is never served for the address's plain lookup or another agent's.
    private final Cache<Key, Result> cache;
    // The requests in the air, by address and agent, so concurrent misses for one pair share one
    // request: a lookup's, or the batch chunk carrying it. Only used with a cache, since without
    // one every lookup is served. Guarded by synchronizing on the map itself.
    private final Map<Key, CompletableFuture<Result>> flights = new HashMap<>();
    private final Semaphore gate;
    private final ExecutorService ownedExecutor;
    private final Executor executor;
    private final int retries;
    private final Duration requestTimeout;

    private VPNDetection(Builder b) {
        HttpClient http = new DeadlineHttpClient(b.httpClient != null ? b.httpClient : defaultHttpClient());
        this.api = new ApiClient(new FixedHttpClientBuilder(http),
                readingLongNames(RequiredMembers.configure(ApiClient.createDefaultObjectMapper())), b.baseUrl);
        this.mapper = api.getObjectMapper();
        api.setReadTimeout(b.requestTimeout);
        api.setResponseInterceptor(response -> Wire.ANSWERED.set(response.statusCode()));
        if (b.apiKey != null) {
            // The `native` generator emits no auth plumbing at all, so the key goes on by hand.
            // Skipped entirely without one: `Authorization: Bearer ` with nothing after it reads
            // as a wrong key, not none.
            api.setRequestInterceptor(rb -> rb.header("Authorization", "Bearer " + b.apiKey));
        }

        this.lookupApi = new LookupWireApi(api);
        this.entitlementApi = new EntitlementWireApi(api);
        this.retries = b.retries;
        this.requestTimeout = b.requestTimeout;
        this.database = new DatabaseApi(api, b.retries);
        this.oauth = new OauthApi(http, api.getObjectMapper(), b.baseUrl, b.retries, b.requestTimeout,
                OauthApi.SYSTEM);
        this.cache = b.cacheEnabled
                ? Caffeine.newBuilder().maximumSize(b.cacheSize).ticker(b.cacheTicker)
                        .expireAfter(lifetimes(b.cacheTtl)).build()
                : null;
        this.gate = new Semaphore(b.concurrency);
        this.ownedExecutor = b.executor == null ? Executors.newCachedThreadPool(daemonThreads()) : null;
        this.executor = b.executor != null ? b.executor : this.ownedExecutor;
    }

    public static Builder builder() {
        return new Builder();
    }

    /** A client with every default. Most callers want {@link #builder()}, to pass an API key. */
    public static VPNDetection create() {
        return builder().build();
    }

    /**
     * Whether an address is private, loopback, link-local, documentation, multicast or otherwise
     * not routable, including the IPv6 equivalents and the 6to4 and Teredo ranges.
     *
     * <p>These are the addresses {@link #lookup(String)} answers locally. Exposed here so the check
     * is reachable from the client you already hold; {@link Bogon#isBogon(String)} is the same
     * check without one.
     */
    public boolean isBogon(String ip) {
        return Bogon.isBogon(ip);
    }

    /** Classify one address with the client's defaults. */
    public Result lookup(String ip) {
        return lookup(ip, new LookupOptions());
    }

    /**
     * Classify one address.
     *
     * <p>A bogon is answered locally and never reaches the network. Text that is no IP address is
     * refused without reaching it either. Every other address is served, then cached for this
     * instance.
     *
     * @throws VPNDetectionException of kind {@link ErrorKind#BAD_REQUEST}, with no status and
     *     nothing sent, for text that is no IP address: a host name, or an address with a port, a
     *     prefix length, spaces around it or an IPv4 octet with a leading zero. The message does not
     *     repeat the text.
     * @throws CappedAnswerException (a {@link VPNDetectionException} of kind {@link
     *     ErrorKind#QUOTA_EXCEEDED}, status 200, never retried) when the answer's {@code
     *     cap_reached} is true (none is today), and {@link CappedAnswerException#result()} is the
     *     answer. A cached one raises again on every call, and no option turns it off. A spent
     *     quota is a 429 without {@code Retry-After}, a plain {@link VPNDetectionException} of kind
     *     {@link ErrorKind#QUOTA_EXCEEDED} that is never retried.
     */
    public Result lookup(String ip, LookupOptions options) {
        Objects.requireNonNull(ip, "ip");
        Objects.requireNonNull(options, "options");
        // Judged, cached and sent as the IPv4 address it carries, if it is mapped, and as one text
        // whatever the spelling of an IPv6 address; a bogon answers with the address as it was read.
        String carried = Bogon.unmapped(ip);
        // The address is a path of its own on the API, so a few words are other calls: "myip" answers
        // for the caller. The text is left out of the message, since a visitor may have written it.
        // Asked before the bogon check, which reads "010.8.8.8" as private space.
        if (!Bogon.isAddress(carried)) {
            throw new VPNDetectionException(ErrorKind.BAD_REQUEST, "not a valid IP address");
        }
        if (Bogon.isBogon(carried)) {
            // Answered here, so it carries no user agent verdict and sends nothing.
            return Result.bogon(carried);
        }
        return lookup(new Key(Bogon.canonical(carried), agentOf(options.userAgentOrNull())), options);
    }

    private Result lookup(Key key, LookupOptions options) {
        return raiseIfCapped(resolve(key, options));
    }

    // The answer for an address and agent: the cache's, another call's in the air, or one request.
    private Result resolve(Key key, LookupOptions options) {
        if (cache == null) {
            return fetch(key, options);
        }
        CompletableFuture<Result> led;
        while (true) {
            CompletableFuture<Result> flight = null;
            Result hit;
            synchronized (flights) {
                // Checked under the lock: a request that lands caches its answer before it leaves
                // the board, so a miss here with nothing on the board means nobody is asking.
                hit = cache.getIfPresent(key);
                if (hit == null) {
                    flight = flights.get(key);
                    if (flight == null) {
                        led = new CompletableFuture<>();
                        flights.put(key, led);
                        break;
                    }
                }
            }
            // Copied outside the lock, which every address shares.
            if (hit != null) {
                return hit.copy();
            }
            try {
                return await(flight);
            } catch (CancellationException e) {
                // The call that led it was interrupted, which is no answer for this one: ask again.
            }
        }
        try {
            Result result = fetch(key, options);
            land(key, led, result, null);
            return result;
        } catch (RuntimeException | Error e) {
            land(key, led, null, e);
            throw e;
        }
    }

    // One GET for one address and agent, cached once it answers.
    private Result fetch(Key key, LookupOptions options) {
        LookupWireApi wire = lookupApi(options, key.agent());
        Result result = Wire.execute(retries(options),
                () -> Result.of(Wire.answer(wire.lookupIpWithHttpInfo(key.ip(), null), "lookup answer")));
        if (cache != null) {
            cache.put(key, result.copy());
        }
        return result;
    }

    // Waits for a request another call is making, interruptibly: its failure is this call's
    // failure, and an interrupted leader surfaces as a CancellationException, meaning ask again.
    private static Result await(CompletableFuture<Result> flight) {
        try {
            return flight.get().copy();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new VPNDetectionException(ErrorKind.NETWORK, "interrupted while waiting for a lookup", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            // A batch lands a capped entry as its failure, which carries the answer: each waiter
            // raises its own, over its own copy.
            if (cause instanceof CappedAnswerException capped) {
                throw new CappedAnswerException(capped.result().orElseThrow().copy());
            }
            if (cause instanceof RuntimeException runtime) {
                throw runtime;
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw new VPNDetectionException(ErrorKind.NETWORK, String.valueOf(cause), cause);
        }
    }

    // Takes a request off the board and hands its outcome to everyone waiting on it. A failure is
    // passed on and never cached. A leader that failed because its thread was interrupted cancels
    // the flight instead, which sends each waiter to ask again rather than fail with it. Called
    // after the answer is cached, so nobody finds the board and the cache both empty for an
    // address that has just been answered.
    private void land(Key key, CompletableFuture<Result> flight, Result result, Throwable error) {
        synchronized (flights) {
            if (flights.get(key) == flight) {
                flights.remove(key);
            }
        }
        if (result != null) {
            flight.complete(result.copy());
        } else if (error == null || Thread.currentThread().isInterrupted()) {
            flight.cancel(false);
        } else {
            flight.completeExceptionally(error);
        }
    }

    /** Classify the address this client is calling from, with the client's defaults. */
    public Result myIp() {
        return myIp(new LookupOptions());
    }

    /**
     * Classify the address this client is calling from.
     *
     * <p>The same answer {@code lookup} would give for that address, at the same cost against your
     * organization's quota. The address is the one our edge observed, so a call made through a proxy or a VPN
     * reports the exit it left through - usually the point of asking.
     *
     * <p>Deliberately NOT cached. The cache is keyed by address, and which address this is IS the
     * question: a machine that moves between networks would otherwise be told where it used to be.
     *
     * @throws CappedAnswerException as {@link #lookup(String, LookupOptions)} does for a capped
     *     answer.
     */
    public Result myIp(LookupOptions options) {
        Objects.requireNonNull(options, "options");
        LookupWireApi wire = lookupApi(options, agentOf(options.userAgentOrNull()));
        return raiseIfCapped(Wire.execute(retries(options),
                () -> Result.of(Wire.answer(wire.lookupMyIpWithHttpInfo(null), "lookup answer"))));
    }

    public CompletableFuture<Result> myIpAsync() {
        return myIpAsync(new LookupOptions());
    }

    public CompletableFuture<Result> myIpAsync(LookupOptions options) {
        return async(() -> myIp(options));
    }

    /** What this client's key is entitled to, with the client's defaults. */
    public Entitlement myEntitlement() {
        return myEntitlement(new LookupOptions());
    }

    /**
     * What this client's key is entitled to, and how much of it has been used.
     *
     * <p>Named for what it answers rather than {@code me}, which sits one letter from {@code myIp}
     * and means something quite different: one is which address you are calling FROM, the other is
     * what the key you are calling WITH may spend.
     *
     * <p>Needs an API key, and fails as {@link ErrorKind#UNAUTHORIZED} otherwise.
     *
     * <p>Usage counts against your organization's quota, from {@code getWindowStart()} to {@code
     * getWindowEnd()}, and it is the same number a lookup is gated on. It can lag by a few
     * seconds, because requests are counted in memory and flushed in aggregate.
     *
     * <p>Deliberately NOT cached: the whole point is what has been spent, and a cached answer is a
     * wrong one within seconds of the next request.
     */
    public Entitlement myEntitlement(LookupOptions options) {
        Objects.requireNonNull(options, "options");
        if (agentOf(options.userAgentOrNull()) != null) {
            throw new VPNDetectionException(ErrorKind.BAD_REQUEST,
                    "an entitlement takes no user agent: it classifies no address");
        }
        ApiClient scoped = scoped(options, null);
        EntitlementWireApi wire = scoped == api ? entitlementApi : new EntitlementWireApi(scoped);
        return Wire.execute(retries(options),
                () -> Wire.answer(wire.myEntitlementWithHttpInfo(), "entitlement"));
    }

    public CompletableFuture<Entitlement> myEntitlementAsync() {
        return myEntitlementAsync(new LookupOptions());
    }

    public CompletableFuture<Entitlement> myEntitlementAsync(LookupOptions options) {
        return async(() -> myEntitlement(options));
    }

    public CompletableFuture<Result> lookupAsync(String ip) {
        return lookupAsync(ip, new LookupOptions());
    }

    public CompletableFuture<Result> lookupAsync(String ip, LookupOptions options) {
        return async(() -> lookup(ip, options));
    }

    /** Classify many addresses concurrently, with the client's defaults. */
    public LinkedHashMap<String, BatchResult> lookupBatch(Collection<String> ips) {
        return lookupBatch(ips, new BatchOptions());
    }

    /**
     * Classify many addresses in as few requests as possible.
     *
     * <p>Takes any number of addresses: sending them in chunks the endpoint accepts is this
     * method's job, not the caller's.
     *
     * <p>Bogons are answered locally and cached answers are reused; everything else goes to the
     * batch endpoint in chunks of up to 1000 addresses and 3 MB, with at most {@code concurrency}
     * chunks in flight, so very long lines never fail the addresses sent beside them: one too long
     * for any chunk is sent alone, and the API's 413 is its error. Keyed by address rather than
     * positional, so duplicates in the input collapse to a single entry and the caller never has to
     * line two lists up. An address that fails carries its
     * error as its value, so one bad entry cannot lose the rest of the answers: the API reports a
     * per-entry failure with the status the single lookup would have answered, and a chunk that
     * fails as a whole marks every address in it. Iteration order is the order the addresses were
     * first seen in the input. The batch endpoint needs a paid plan: a free-plan key's request of two
     * or more addresses is a {@link ErrorKind#BAD_REQUEST} (HTTP 402). A request of one address is
     * answered as its lookup would be. An entry whose answer's {@code cap_reached}
     * is true is that entry's failure, a {@link CappedAnswerException} with the answer as {@link
     * CappedAnswerException#result()}, as a failing address's is; the batch still returns. Interrupting
     * the calling thread ends the wait: each address not yet answered carries a {@link
     * ErrorKind#NETWORK} error, and the thread stays interrupted.
     */
    public LinkedHashMap<String, BatchResult> lookupBatch(Collection<String> ips, BatchOptions options) {
        Objects.requireNonNull(ips, "ips");
        Objects.requireNonNull(options, "options");
        Integer perCall = options.concurrencyOrNull();
        if (perCall != null && perCall < 1) {
            // A semaphore with no permits admits no chunk, so the batch would wait forever.
            throw new VPNDetectionException(ErrorKind.BAD_REQUEST,
                    "concurrency must be at least 1, got " + perCall);
        }
        // A per-call concurrency gets its OWN semaphore. Reusing the instance's would silently cap
        // the override at the client's setting, which passes any test that does not measure peak.
        Semaphore limit = perCall == null ? gate : new Semaphore(perCall);

        // An IPv4-mapped address is sent as the address it carries, and an IPv6 one as one text, once
        // however many of its spellings were asked with one agent, and answered under each one asked.
        // Each address goes with the agent userAgents names for it as given, else the batch's userAgent.
        LinkedHashSet<String> asked = new LinkedHashSet<>(ips);
        Map<String, String> agents = options.userAgentsOrEmpty();
        String everyAgent = agentOf(options.userAgentOrNull());
        Map<String, Key> keyOf = new HashMap<>();
        LinkedHashSet<Key> unique = new LinkedHashSet<>();
        for (String ip : asked) {
            String agent = agents.containsKey(ip) ? agentOf(agents.get(ip)) : everyAgent;
            String carried = Bogon.unmapped(ip);
            Key key = new Key(Bogon.isBogon(carried) ? carried : Bogon.canonical(carried), agent);
            keyOf.put(ip, key);
            unique.add(key);
        }
        Map<Key, BatchResult> answers = new HashMap<>();
        List<Key> pending = new ArrayList<>();
        // An address already in the air is awaited rather than sent again, and every address this
        // batch sends is boarded before a chunk is built, so a lookup arriving meanwhile awaits the
        // batch's answer.
        Map<Key, CompletableFuture<Result>> joined = new LinkedHashMap<>();
        Map<Key, CompletableFuture<Result>> boarded = new HashMap<>();
        BatchResult agentTooLong = BatchResult.failed(new VPNDetectionException(
                ErrorKind.BAD_REQUEST, "the user agent is too long for a request"));
        // Measured before any address is boarded, so a failure here leaves nobody waiting.
        Set<Key> noBody = unique.stream().filter(this::noBodyHoldsAgent).collect(Collectors.toSet());
        for (Key key : unique) {
            // What is no address is sent, so the API's refusal comes back under it.
            if (Bogon.isAddress(key.ip()) && Bogon.isBogon(key.ip())) {
                answers.put(key, BatchResult.found(Result.bogon(key.ip())));
                continue;
            }
            if (noBody.contains(key)) {
                answers.put(key, agentTooLong);
                continue;
            }
            if (cache != null) {
                Result hit;
                synchronized (flights) {
                    hit = cache.getIfPresent(key);
                    if (hit == null) {
                        CompletableFuture<Result> inAir = flights.get(key);
                        if (inAir != null) {
                            joined.put(key, inAir);
                            continue;
                        }
                        CompletableFuture<Result> flight = new CompletableFuture<>();
                        flights.put(key, flight);
                        boarded.put(key, flight);
                    }
                }
                if (hit != null) {
                    answers.put(key, entryOf(hit.copy()));
                    continue;
                }
            }
            pending.add(key);
        }

        LookupWireApi wire = lookupApi(options, null);
        int callRetries = retries(options);
        try {
            List<List<Key>> requests = chunks(pending);
            List<CompletableFuture<Map<Key, BatchResult>>> sent = new ArrayList<>();
            for (List<Key> chunk : requests) {
                sent.add(submit(limit, chunk, wire, callRetries, boarded));
            }
            for (int i = 0; i < sent.size(); i++) {
                answers.putAll(awaitChunk(sent.get(i), requests.get(i)));
            }
        } catch (RuntimeException | Error e) {
            // A chunk that never answered still releases whoever waits on its addresses. Landing
            // twice is harmless: a flight takes its first outcome only.
            boarded.forEach((key, flight) -> land(key, flight, null, null));
            throw e;
        }
        joined.forEach((key, flight) -> answers.put(key, awaitForBatch(key, flight, options)));
        LinkedHashMap<String, BatchResult> out = new LinkedHashMap<>();
        for (String ip : asked) {
            out.put(ip, answers.get(keyOf.get(ip)));
        }
        return out;
    }

    // Interruptible, as a lookup's wait is. The request itself runs on, and caches what it is answered.
    private static Map<Key, BatchResult> awaitChunk(CompletableFuture<Map<Key, BatchResult>> sent,
            List<Key> chunk) {
        try {
            sent.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return failedChunk(chunk,
                    new VPNDetectionException(ErrorKind.NETWORK, "interrupted while waiting for a batch", e));
        } catch (ExecutionException e) {
            // join() below throws it.
        }
        return sent.join();
    }

    // Chunks that each hold an address once, since a request keys its answers and its user_agents by
    // address: one address asked with two agents goes in two requests. Each has at most BATCH_MAX
    // addresses and a body the API reads, unless one address alone is past that. Measured one address
    // at a time, so sizing never builds a body of everything passed.
    private List<List<Key>> chunks(List<Key> pending) {
        Map<String, Integer> seen = new HashMap<>();
        List<List<Key>> rounds = new ArrayList<>();
        for (Key key : pending) {
            int round = seen.merge(key.ip(), 1, Integer::sum) - 1;
            if (round == rounds.size()) {
                rounds.add(new ArrayList<>());
            }
            rounds.get(round).add(key);
        }
        List<List<Key>> out = new ArrayList<>();
        for (List<Key> round : rounds) {
            int from = 0;
            long bytes = BATCH_EMPTY_BYTES;
            for (int i = 0; i < round.size(); i++) {
                long entry = bytesOf(round.get(i));
                if (i > from && (i - from == BATCH_MAX || bytes + entry > BATCH_MAX_BYTES)) {
                    out.add(List.copyOf(round.subList(from, i)));
                    from = i;
                    bytes = BATCH_EMPTY_BYTES;
                }
                bytes += entry;
            }
            out.add(List.copyOf(round.subList(from, round.size())));
        }
        return out;
    }

    // Whether the agent alone puts a request for this address past what the API reads, so every such
    // request would be refused. An address too long to be written twice, as one with an agent is, is
    // still sent, for the API to refuse.
    private boolean noBodyHoldsAgent(Key key) {
        // A body of this address alone has neither of the two commas bytesOf counts.
        return key.agent() != null
                && BATCH_EMPTY_BYTES + bytesOf(key) - 2 > BATCH_MAX_BYTES
                && BATCH_EMPTY_BYTES + 2 * sentBytes(key.ip()) + 1 <= BATCH_MAX_BYTES;
    }

    // What one address adds to a batch's body: its text and a comma in `ips`, and the text again
    // beside its agent in `user_agents`.
    private long bytesOf(Key key) {
        long ip = sentBytes(key.ip());
        return ip + 1 + (key.agent() == null ? 0 : ip + sentBytes(key.agent()) + 2);
    }

    // What `text` takes in a request body, quoted and escaped by the mapper the body goes through. One
    // longer than any body is not written, since it goes alone whatever it comes to; a null, which
    // goes out as `null`, is four bytes.
    private long sentBytes(String text) {
        if (text != null && text.length() > BATCH_MAX_BYTES) {
            return text.length();
        }
        try {
            return mapper.writeValueAsBytes(text).length;
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("a string could not be written as JSON", e);
        }
    }

    public CompletableFuture<LinkedHashMap<String, BatchResult>> lookupBatchAsync(Collection<String> ips) {
        return lookupBatchAsync(ips, new BatchOptions());
    }

    /**
     * The same batch off the calling thread.
     *
     * <p>A supplied executor must be able to grow: this coordinator occupies one of its threads
     * while the lookups occupy the rest, so a fixed pool can deadlock. The default executor and a
     * virtual-thread executor are both fine.
     */
    public CompletableFuture<LinkedHashMap<String, BatchResult>> lookupBatchAsync(
            Collection<String> ips, BatchOptions options) {
        return async(() -> lookupBatch(ips, options));
    }

    /** The licensed dataset downloads, for keys that carry the {@code db.download} scope. */
    public DatabaseApi database() {
        return database;
    }

    /**
     * Sign a person in with OAuth's device flow, so a program on their machine is handed one of their
     * API keys instead of asking them to paste it. These requests never carry this client's key.
     */
    public OauthApi oauth() {
        return oauth;
    }

    /**
     * Releases the thread pool this client created. A supplied executor is left alone.
     *
     * <p>Without the pool, the async calls and a batch with addresses left to send fail with a {@link
     * VPNDetectionException} saying the client is closed. The calls made on your own thread, {@link
     * #lookup(String)} among them, still work.
     */
    @Override
    public void close() {
        if (ownedExecutor != null) {
            ownedExecutor.shutdown();
        }
    }

    // A call run on the executor. Its failure arrives through the future, a closed client's included.
    private <T> CompletableFuture<T> async(Supplier<T> call) {
        try {
            return CompletableFuture.supplyAsync(call, executor);
        } catch (RejectedExecutionException e) {
            if (!isClosed()) {
                throw e;
            }
            return CompletableFuture.failedFuture(closed(e));
        }
    }

    private boolean isClosed() {
        return ownedExecutor != null && ownedExecutor.isShutdown();
    }

    private static VPNDetectionException closed(RejectedExecutionException cause) {
        return new VPNDetectionException(ErrorKind.BAD_REQUEST,
                "the client is closed, so it can start no async call and send no batch", cause);
    }

    // Trimmed, so a key read from a file loses its newline, and blanks alone are no key: an empty
    // key went out as `Authorization: Bearer ` through 6.4.2. A control character left inside
    // failed every call with the JDK's raw IllegalArgumentException, or went out on the wire, so
    // it is refused here, naming the cause and not the key. The JDK sends a header as ASCII, so `é`
    // went out as `?` and `中` failed every call the same raw way (6.9.1, measured 2026-10-26): any
    // character past ASCII is refused too.
    static String apiKeyOf(String key) {
        String trimmed = key == null ? "" : key.strip();
        if (trimmed.isEmpty()) {
            return null;
        }
        if (trimmed.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("the API key holds a control character");
        }
        if (trimmed.chars().anyMatch(c -> c > 0x7f)) {
            throw new IllegalArgumentException("the API key holds a character outside ASCII");
        }
        return trimmed;
    }

    static Duration positive(Duration value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isZero() || value.isNegative()) {
            throw new IllegalArgumentException(name + " must be positive");
        }
        try {
            // The deadline DeadlineHttpClient races is counted in nanoseconds.
            value.toNanos();
        } catch (ArithmeticException tooLong) {
            throw new IllegalArgumentException(name + " is too long to count in nanoseconds", tooLong);
        }
        return value;
    }

    // A batch's errors are keyed by each address as sent, and Jackson refuses a member name past 50,000
    // characters, which failed every address answered beside such a line.
    private static ObjectMapper readingLongNames(ObjectMapper mapper) {
        JsonFactory factory = mapper.getFactory();
        factory.setStreamReadConstraints(
                factory.streamReadConstraints().rebuild().maxNameLength(BATCH_MAX_BYTES).build());
        return mapper;
    }

    private int retries(LookupOptions options) {
        Integer perCall = options.retriesOrNull();
        return perCall != null ? perCall : retries;
    }

    private LookupWireApi lookupApi(LookupOptions options, String agent) {
        ApiClient scoped = scoped(options, agent);
        return scoped == api ? lookupApi : new LookupWireApi(scoped);
    }

    // A generated API class reads its timeout once, when it is built, so a per-call timeout needs
    // an instance of its own. That is a handful of field copies over the SAME HttpClient, not a
    // second connection pool. So does a user agent, whose query parameter is set here rather than
    // by the generated layer: URLEncoder leaves `*` literal and sends a lone surrogate as `?`, so it
    // is percent-encoded over UTF-8 with only A-Z a-z 0-9 - . _ ~ literal, and sent at any length.
    private ApiClient scoped(LookupOptions options, String agent) {
        Duration perCall = options.requestTimeoutOrNull();
        boolean ownTimeout = perCall != null && !perCall.equals(requestTimeout);
        if (!ownTimeout && agent == null) {
            return api;
        }
        ApiClient scoped = new ApiClient(new FixedHttpClientBuilder(api.getHttpClient()),
                api.getObjectMapper(), api.getBaseUri());
        scoped.setReadTimeout(ownTimeout ? perCall : requestTimeout);
        scoped.setResponseInterceptor(api.getResponseInterceptor());
        Consumer<HttpRequest.Builder> key = api.getRequestInterceptor();
        if (agent == null) {
            scoped.setRequestInterceptor(key);
            return scoped;
        }
        String query = "user_agent=" + OauthApi.percentEncode("userAgent", agent);
        scoped.setRequestInterceptor(rb -> {
            URI uri = rb.build().uri();
            rb.uri(URI.create(uri + (uri.getRawQuery() == null ? "?" : "&") + query));
            if (key != null) {
                key.accept(rb);
            }
        });
        return scoped;
    }

    // The permit is taken on the CALLING thread, before the task is handed to the executor, so at
    // most `concurrency` chunks ever exist. Acquiring inside the task would queue every chunk at
    // once and let a large batch conjure a thread per chunk.
    private CompletableFuture<Map<Key, BatchResult>> submit(Semaphore limit, List<Key> chunk,
            LookupWireApi wire, int callRetries, Map<Key, CompletableFuture<Result>> boarded) {
        try {
            limit.acquire();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            // This batch was interrupted: whoever waits on these addresses asks again.
            for (Key key : chunk) {
                CompletableFuture<Result> flight = boarded.get(key);
                if (flight != null) {
                    land(key, flight, null, null);
                }
            }
            return CompletableFuture.completedFuture(failedChunk(chunk,
                    new VPNDetectionException(ErrorKind.NETWORK, "interrupted while starting a batch", e)));
        }
        Supplier<Map<Key, BatchResult>> send = () -> {
            try {
                Map<Key, BatchResult> answered = lookupChunk(chunk, wire, callRetries);
                answered.forEach((key, answer) -> {
                    CompletableFuture<Result> flight = boarded.get(key);
                    if (flight != null) {
                        land(key, flight, answer.result().orElse(null), answer.error().orElse(null));
                    }
                });
                return answered;
            } finally {
                limit.release();
            }
        };
        try {
            return CompletableFuture.supplyAsync(send, executor);
        } catch (RuntimeException e) {
            // The task never ran, so nothing else gives its permit back.
            limit.release();
            if (e instanceof RejectedExecutionException rejected && isClosed()) {
                throw closed(rejected);
            }
            throw e;
        }
    }

    // A batch's answer for an address a lookup was already fetching. Should that lookup be
    // interrupted, the address is asked again, as a lookup of its own under this batch's options.
    private BatchResult awaitForBatch(Key key, CompletableFuture<Result> flight, BatchOptions options) {
        try {
            try {
                return entryOf(await(flight));
            } catch (CancellationException e) {
                return BatchResult.found(lookup(key, options));
            }
        } catch (VPNDetectionException e) {
            return BatchResult.failed(e);
        }
    }

    // One POST /batch, mapped back onto the addresses it was asked about. A chunk-level failure -
    // the call refused, the transport failing, the retries exhausted - becomes every address's
    // error, exactly as it would have been had each been looked up alone.
    private Map<Key, BatchResult> lookupChunk(List<Key> chunk, LookupWireApi wire, int callRetries) {
        BatchLookupResponse body;
        try {
            List<String> ips = new ArrayList<>(chunk.size());
            Map<String, String> agents = new LinkedHashMap<>();
            for (Key key : chunk) {
                ips.add(key.ip());
                if (key.agent() != null) {
                    agents.put(key.ip(), key.agent());
                }
            }
            // Keyed by each address as `ips` sends it, and only in a chunk where one carries an
            // agent: the generated request starts user_agents as an empty map, which would go out
            // on every batch.
            BatchLookupRequest request = new BatchLookupRequest().ips(ips)
                    .userAgents(agents.isEmpty() ? null : agents);
            body = Wire.execute(callRetries,
                    () -> Wire.answer(wire.lookupBatchWithHttpInfo(request), "batch answer"));
        } catch (VPNDetectionException e) {
            return failedChunk(chunk, e);
        }
        Map<String, LookupResponse> served = body.getResults() == null ? Map.of() : body.getResults();
        Map<String, BatchLookupError> failed = body.getErrors() == null ? Map.of() : body.getErrors();
        Map<Key, BatchResult> out = new HashMap<>();
        for (Key key : chunk) {
            String ip = key.ip();
            LookupResponse answer = served.get(ip);
            if (answer != null) {
                Result result = Result.of(answer);
                if (cache != null) {
                    cache.put(key, result.copy());
                }
                out.put(key, entryOf(result));
                continue;
            }
            BatchLookupError entry = failed.get(ip);
            if (entry != null) {
                int status = entry.getStatus() == null ? 500 : entry.getStatus();
                out.put(key, BatchResult.failed(Wire.fromEntry(status, entry.getError())));
                continue;
            }
            out.put(key, BatchResult.failed(new VPNDetectionException(
                    ErrorKind.SERVER_ERROR, "the batch answer did not include " + ip, 200, null, null)));
        }
        return out;
    }

    private static Map<Key, BatchResult> failedChunk(List<Key> chunk, VPNDetectionException error) {
        Map<Key, BatchResult> out = new HashMap<>();
        for (Key key : chunk) {
            out.put(key, BatchResult.failed(error));
        }
        return out;
    }

    // An address as sent, and the user agent sent with it, null for none.
    private record Key(String ip, String agent) {}

    // A pattern reads a surrogate pair as one code point, so this matches only half of one.
    private static final Pattern LONE_SURROGATE = Pattern.compile("[\\x{D800}-\\x{DFFF}]");

    // An empty user agent is none, as the API reads `user_agent=`. A lone surrogate, which only a
    // caller's own code can hold, has no UTF-8: it goes as U+FFFD rather than fail the call.
    private static String agentOf(String agent) {
        if (agent == null || agent.isEmpty()) {
            return null;
        }
        return LONE_SURROGATE.matcher(agent).replaceAll("\uFFFD");
    }

    private static HttpClient defaultHttpClient() {
        return HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                // Database.downloadUrl reads the Location off a 302 rather than following it.
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    private static ThreadFactory daemonThreads() {
        AtomicLong seq = new AtomicLong();
        return runnable -> {
            Thread t = new Thread(runnable, "vpndetection-" + seq.incrementAndGet());
            t.setDaemon(true);
            return t;
        };
    }

    /** The longest a capped answer stays cached. */
    static final Duration REDUCED_ANSWER_LIFE = Duration.ofSeconds(60);

    // A capped answer (capReached true, none is served now) can change as soon as the
    // organization's plan or cap does, so it is kept a minute at most rather than the whole TTL. It
    // is still kept, so a busy address is asked once a minute, and every hit raises again.
    static Duration lifeOf(Result result, Duration ttl) {
        boolean reduced = result.capReached().orElse(false);
        return reduced && ttl.compareTo(REDUCED_ANSWER_LIFE) > 0 ? REDUCED_ANSWER_LIFE : ttl;
    }

    // A capped answer is a failed lookup: it raises, carrying the answer for a catch that carries on.
    private static Result raiseIfCapped(Result result) {
        if (result.capReached().orElse(false)) {
            throw new CappedAnswerException(result);
        }
        return result;
    }

    // A batch entry's value: the answer, or for a capped one the same failure a lookup raises.
    private static BatchResult entryOf(Result result) {
        return result.capReached().orElse(false)
                ? BatchResult.failed(new CappedAnswerException(result))
                : BatchResult.found(result);
    }

    // Each entry's life from the moment it is written, a lookup's and a batch entry's alike; a read
    // leaves it as it was.
    private static Expiry<Key, Result> lifetimes(Duration ttl) {
        return new Expiry<>() {
            @Override
            public long expireAfterCreate(Key key, Result result, long now) {
                return nanos(lifeOf(result, ttl));
            }

            @Override
            public long expireAfterUpdate(Key key, Result result, long now, long left) {
                return nanos(lifeOf(result, ttl));
            }

            @Override
            public long expireAfterRead(Key key, Result result, long now, long left) {
                return left;
            }
        };
    }

    // Saturated, as Caffeine's own expireAfterWrite reads a Duration past Long.MAX_VALUE ns.
    private static long nanos(Duration life) {
        try {
            return life.toNanos();
        } catch (ArithmeticException e) {
            return life.isNegative() ? Long.MIN_VALUE : Long.MAX_VALUE;
        }
    }

    /** Settings for a {@link VPNDetection} client. Every one of them has a working default. */
    public static final class Builder {
        private String apiKey;
        private String baseUrl = DEFAULT_BASE_URL;
        private boolean cacheEnabled = true;
        private long cacheSize = 10_000;
        private Duration cacheTtl = Duration.ofHours(1);
        private Ticker cacheTicker = Ticker.systemTicker();
        private int concurrency = 8;
        private int retries = 2;
        private Duration requestTimeout = Duration.ofSeconds(30);
        private HttpClient httpClient;
        private Executor executor;

        private Builder() {}

        /**
         * Your API key: create a free one in the console at https://app.vpndetection.io, and read it
         * from your environment ({@code VPNDETECTION_API_KEY}). A batch needs a key on a paid plan.
         * The key is trimmed, and one of blanks alone is no key.
         *
         * @throws IllegalArgumentException for a key holding a control character or a character
         *     outside ASCII, which no call could send.
         */
        public Builder apiKey(String apiKey) {
            this.apiKey = apiKeyOf(apiKey);
            return this;
        }

        /**
         * Where the API is served. Default {@value VPNDetection#DEFAULT_BASE_URL}.
         *
         * <p>An http or https URL with a host: anything else is refused here, where a call would
         * otherwise fail with the JDK's own error. So is an {@code @} past the host, which a password
         * holding a raw {@code /}, {@code ?} or {@code #} leaves there, the host read short: write
         * those as {@code %2F}, {@code %3F} and {@code %23}, and an {@code @} in a path as {@code %40}.
         *
         * <p>A trailing slash is dropped. Every path this client appends begins with one, and a
         * doubled slash is a different path to the server: production answers it with a redirect,
         * which this client does not follow, so every call would fail.
         *
         * @throws IllegalArgumentException for a value that is no http or https URL with a host,
         *     "api.vpndetection.io" with no scheme being the usual slip, or that holds an {@code @}
         *     past its host.
         */
        public Builder baseUrl(String baseUrl) {
            Objects.requireNonNull(baseUrl, "baseUrl");
            this.baseUrl = absolute(baseUrl.replaceAll("/+$", ""));
            return this;
        }

        // The JDK's client takes an absolute http or https URI with a host, and says so only when a
        // request is built, so "api.vpndetection.io" built a client whose every call threw the JDK's
        // own IllegalArgumentException. The value is left out of the message: a URL may carry a login.
        private static String absolute(String baseUrl) {
            URI uri;
            try {
                uri = new URI(baseUrl);
            } catch (URISyntaxException e) {
                // Its message quotes the whole text, so it is not kept as the cause.
                throw new IllegalArgumentException("baseUrl is not a URL: " + e.getReason());
            }
            String scheme = uri.getScheme();
            boolean web = scheme != null && (scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"));
            if (!web || uri.getHost() == null) {
                throw new IllegalArgumentException(
                        "baseUrl must be an http or https URL with a host, such as " + DEFAULT_BASE_URL);
            }
            // A password holding a raw /, ? or # ends the host early: https://alice:123/456@host names
            // the host alice and port 123, where the key would go. The rest, its @ too, lands past it.
            String pastHost = uri.getRawPath() + " " + uri.getRawQuery() + " " + uri.getRawFragment();
            if (pastHost.indexOf('@') >= 0) {
                throw new IllegalArgumentException("baseUrl holds an @ past its host. Write a /, ? or # in a "
                        + "password as %2F, %3F or %23, and an @ in a path as %40");
            }
            // The JDK accepts one, and fails only once a request is sent.
            if (uri.getPort() > 0xffff) {
                throw new IllegalArgumentException("baseUrl's port is past 65535");
            }
            return baseUrl;
        }

        /** Pass {@code false} to disable caching. */
        public Builder cacheEnabled(boolean cacheEnabled) {
            this.cacheEnabled = cacheEnabled;
            return this;
        }

        /**
         * Maximum number of addresses held. Default 10000.
         *
         * @throws IllegalArgumentException for a size below 1. A cache that holds nothing is turned
         *     off with {@link #cacheEnabled}, and a negative size is no size at all.
         */
        public Builder cacheSize(long cacheSize) {
            if (cacheSize < 1) {
                throw new IllegalArgumentException("cacheSize must be at least 1");
            }
            this.cacheSize = cacheSize;
            return this;
        }

        /**
         * How long an answer stays fresh. Default 1 hour. An answer whose {@link
         * Result#capReached()} is true stays a minute at most, since it can change as soon as the
         * organization's plan or cap does, and every hit raises again.
         *
         * @throws IllegalArgumentException for a TTL under one millisecond, zero and a negative
         *     duration included: an answer that old is gone before a repeat can ask for it, so the
         *     client would cache nothing. Turn the cache off with {@link #cacheEnabled} instead.
         */
        public Builder cacheTtl(Duration cacheTtl) {
            Objects.requireNonNull(cacheTtl, "cacheTtl");
            if (cacheTtl.compareTo(MIN_CACHE_TTL) < 0) {
                throw new IllegalArgumentException("cacheTtl must be at least 1 millisecond");
            }
            this.cacheTtl = cacheTtl;
            return this;
        }

        // The cache's clock, which a test moves rather than waits on.
        Builder cacheTicker(Ticker cacheTicker) {
            this.cacheTicker = Objects.requireNonNull(cacheTicker, "cacheTicker");
            return this;
        }

        /** Concurrent batch requests, chunks of up to 1000 addresses and 3 MB, during a batch. Default 8. */
        public Builder concurrency(int concurrency) {
            if (concurrency < 1) {
                throw new IllegalArgumentException("concurrency must be at least 1");
            }
            this.concurrency = concurrency;
            return this;
        }

        /** Retry attempts for a transient failure. Default 2. */
        public Builder retries(int retries) {
            if (retries < 0) {
                throw new IllegalArgumentException("retries cannot be negative");
            }
            this.retries = retries;
            return this;
        }

        /**
         * How long one attempt at a call may take, response body included, before it is abandoned
         * as a retryable {@link ErrorKind#NETWORK} failure. Default 30 seconds.
         *
         * <p>Per ATTEMPT, so a call that is retried can take longer in total. Overridable per call
         * with {@link LookupOptions#requestTimeout}. A dataset transfer is not bounded by it.
         *
         * @throws IllegalArgumentException for zero, a negative duration, or one too long to count
         *     in nanoseconds (about 292 years). Accepted, each would fail EVERY call rather than
         *     bound it, and the same holds for the per-call timeouts.
         */
        public Builder requestTimeout(Duration requestTimeout) {
            this.requestTimeout = positive(requestTimeout, "requestTimeout");
            return this;
        }

        /**
         * Use a specific {@link HttpClient}, for a proxy, a custom SSL context or a test double.
         *
         * <p>It must NOT follow redirects, or {@link DatabaseApi#downloadUrl} will fetch the dataset
         * instead of returning its link. API calls go through its {@code sendAsync}, which is how
         * {@link #requestTimeout} holds even where the client itself ignores a request's timeout.
         */
        public Builder httpClient(HttpClient httpClient) {
            this.httpClient = Objects.requireNonNull(httpClient, "httpClient");
            return this;
        }

        /**
         * Where batch and async work runs. Defaults to a cached pool of daemon threads, held to the
         * configured concurrency by the client's own limiter; on Java 21 and up,
         * {@code Executors.newVirtualThreadPerTaskExecutor()} is a good substitute. The client will
         * not shut down an executor it did not create.
         */
        public Builder executor(Executor executor) {
            this.executor = Objects.requireNonNull(executor, "executor");
            return this;
        }

        public VPNDetection build() {
            return new VPNDetection(this);
        }
    }

    /**
     * Hands the generated client one already-built {@link HttpClient}.
     *
     * <p>{@code ApiClient} only accepts a {@link HttpClient.Builder} and calls {@code build()} once
     * per generated API class, so a real builder would produce a second client, with its own
     * selector thread and connection pool, for every API added here.
     */
    private static final class FixedHttpClientBuilder implements HttpClient.Builder {
        private final HttpClient client;

        FixedHttpClientBuilder(HttpClient client) {
            this.client = client;
        }

        @Override
        public HttpClient build() {
            return client;
        }

        @Override
        public HttpClient.Builder cookieHandler(CookieHandler cookieHandler) {
            return this;
        }

        @Override
        public HttpClient.Builder connectTimeout(Duration duration) {
            return this;
        }

        @Override
        public HttpClient.Builder sslContext(SSLContext sslContext) {
            return this;
        }

        @Override
        public HttpClient.Builder sslParameters(SSLParameters sslParameters) {
            return this;
        }

        @Override
        public HttpClient.Builder executor(Executor executor) {
            return this;
        }

        @Override
        public HttpClient.Builder followRedirects(HttpClient.Redirect policy) {
            return this;
        }

        @Override
        public HttpClient.Builder version(HttpClient.Version version) {
            return this;
        }

        @Override
        public HttpClient.Builder priority(int priority) {
            return this;
        }

        @Override
        public HttpClient.Builder proxy(ProxySelector proxySelector) {
            return this;
        }

        @Override
        public HttpClient.Builder authenticator(Authenticator authenticator) {
            return this;
        }
    }
}

package io.vpndetection;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.vpndetection.internal.ApiClient;
import io.vpndetection.model.AbuseContact;
import io.vpndetection.model.Asn;
import io.vpndetection.model.BitTorrentDetail;
import io.vpndetection.model.BotDetail;
import io.vpndetection.model.CarrierDetail;
import io.vpndetection.model.ClassDetail;
import io.vpndetection.model.Company;
import io.vpndetection.model.DnsResolverDetail;
import io.vpndetection.model.IspproxyDetail;
import io.vpndetection.model.Location;
import io.vpndetection.model.LookupResponse;
import io.vpndetection.model.ProxyDetail;
import io.vpndetection.model.PubproxyDetail;
import io.vpndetection.model.SatelliteDetail;
import io.vpndetection.model.SmtpDetail;
import io.vpndetection.model.SshDetail;
import io.vpndetection.model.UserAgentVerdict;
import io.vpndetection.model.VpnDetail;
import io.vpndetection.model.WebDetail;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * What a lookup answers.
 *
 * <p>An <b>empty</b> {@code Optional} is a member your plan does not include. It never means "we
 * could not check", so empty and {@code false} are genuinely different answers: empty is "not in
 * your plan", {@code false} is "checked, and no". Call {@code orElse(false)} on the Optional
 * for the common case where you only care whether the address is flagged.
 *
 * <p>A detail object that is present but empty ({@link #web()}'s empty list) means the flag above
 * it is false. A populated one carries every key your plan answers.
 */
public final class Result {
    // Nulls written too, so a member left out stays left out rather than taking the model's default.
    private static final ObjectMapper COPIER =
            ApiClient.createDefaultObjectMapper().setSerializationInclusion(JsonInclude.Include.ALWAYS);

    private final LookupResponse raw;
    private final boolean bogon;

    private Result(LookupResponse raw, boolean bogon) {
        this.raw = raw;
        this.bogon = bogon;
    }

    static Result of(LookupResponse body) {
        return new Result(body, Boolean.TRUE.equals(body.getIsBogon()));
    }

    // With models of its own. The generated models have setters, so what the cache or a shared request
    // keeps is never an object a caller holds.
    Result copy() {
        return new Result(COPIER.convertValue(raw, LookupResponse.class), bogon);
    }

    /**
     * The answer a bogon gets, in the full shape the API serves at its widest plan: {@link
     * #isBogon()} true and every other flag present and false, every detail object present and
     * empty, and the location and AS with every field empty, as the API answers a bogon.
     *
     * <p>Note this is deliberately the WIDEST shape regardless of your plan, so do not infer which
     * fields your plan includes from a bogon answer.
     */
    static Result bogon(String ip) {
        LookupResponse r = new LookupResponse()
                .ip(ip)
                .isBogon(true)
                .isVpn(false)
                .isHosting(false)
                .isRelay(false)
                .isTor(false)
                .isCdn(false)
                .isBot(false)
                .isResproxy(false)
                .isDcproxy(false)
                .isMobproxy(false)
                .isIspproxy(false)
                .isPubproxy(false)
                .isAnycast(false)
                .isCarrier(false)
                .isSatellite(false)
                .isSsh(false)
                .isSmtp(false)
                .isWeb(false)
                .isDnsResolver(false)
                .isBittorrent(false)
                .vpn(new VpnDetail())
                .hosting(new ClassDetail())
                .relay(new ClassDetail())
                .tor(new ClassDetail())
                .cdn(new ClassDetail())
                .bot(new BotDetail())
                .resproxy(new ProxyDetail())
                .dcproxy(new ProxyDetail())
                .mobproxy(new ProxyDetail())
                .ispproxy(new IspproxyDetail())
                .pubproxy(new PubproxyDetail())
                .carrier(new CarrierDetail())
                .satellite(new SatelliteDetail())
                .ssh(new SshDetail())
                .smtp(new SmtpDetail())
                .web(new ArrayList<>())
                .dnsResolver(new DnsResolverDetail())
                .bittorrent(new BitTorrentDetail())
                .location(new Location()
                        .continent("")
                        .continentName("")
                        .country("")
                        .countryName("")
                        .timezone("")
                        .currencyCode("")
                        .currencyName("")
                        .currencySymbol("")
                        .flagEmoji("")
                        .flagUnicode("")
                        .region("")
                        .regionCode("")
                        .city("")
                        .postalCode("")
                        .latitude(BigDecimal.ZERO)
                        .longitude(BigDecimal.ZERO)
                        .accuracyRadius(0)
                        .geonameId("")
                        .dmaCode("")
                        .lastChanged(""))
                .asn(new Asn().asn(0L).name("").domain("").type("").prefix("").country("").rpkiStatus(""))
                .company(new Company().name("").domain("").type("").country(""))
                .hostname("")
                .abuse(new AbuseContact()
                        .email("")
                        .name("")
                        .phone("")
                        .address("")
                        .country("")
                        .network("")
                        .validated(false)
                        .unvalidatedSince(""));
        return new Result(r, true);
    }

    /** The address that was looked up, normalized. */
    public String ip() {
        return raw.getIp();
    }

    /**
     * Whether the address is VPN infrastructure. Every answer to a lookup that returns carries it,
     * and an empty {@code Optional} means "not in this answer", never "not a VPN". Call {@code
     * orElse(false)} for the common case where you only care whether the address is flagged.
     */
    public Optional<Boolean> isVpn() {
        return Optional.ofNullable(raw.getIsVpn());
    }

    /**
     * True for reserved space (private, loopback, documentation and the like), which the client
     * answers locally without a request. A served answer carries the API's own {@code is_bogon},
     * and this reads it.
     */
    public boolean isBogon() {
        return bogon;
    }

    public Optional<Boolean> isHosting() {
        return Optional.ofNullable(raw.getIsHosting());
    }

    public Optional<Boolean> isRelay() {
        return Optional.ofNullable(raw.getIsRelay());
    }

    public Optional<Boolean> isTor() {
        return Optional.ofNullable(raw.getIsTor());
    }

    public Optional<Boolean> isCdn() {
        return Optional.ofNullable(raw.getIsCdn());
    }

    /**
     * Whether an automated client uses the address: a search engine's or an AI company's crawler, an
     * uptime monitor, an internet scanner or a webhook sender. On a paid plan.
     */
    public Optional<Boolean> isBot() {
        return Optional.ofNullable(raw.getIsBot());
    }

    public Optional<Boolean> isResproxy() {
        return Optional.ofNullable(raw.getIsResproxy());
    }

    public Optional<Boolean> isDcproxy() {
        return Optional.ofNullable(raw.getIsDcproxy());
    }

    public Optional<Boolean> isMobproxy() {
        return Optional.ofNullable(raw.getIsMobproxy());
    }

    /**
     * Whether the address is one an ISP proxy service sells or runs on: a proxy server in a
     * datacenter, on address space an internet service provider registers or announces, listed in
     * the last 90 days. On a paid plan.
     */
    public Optional<Boolean> isIspproxy() {
        return Optional.ofNullable(raw.getIsIspproxy());
    }

    /**
     * Whether a public proxy, one anyone can connect through, was seen listening on the address or
     * sending its traffic out from it in the last 90 days. On a paid plan.
     */
    public Optional<Boolean> isPubproxy() {
        return Optional.ofNullable(raw.getIsPubproxy());
    }

    /**
     * Whether the address is announced from many places at once, as a public DNS resolver's or a
     * CDN's edge is. On every answer.
     */
    public Optional<Boolean> isAnycast() {
        return Optional.ofNullable(raw.getIsAnycast());
    }

    /** Whether the address is a mobile carrier's, where many phones can share one address. On a paid plan. */
    public Optional<Boolean> isCarrier() {
        return Optional.ofNullable(raw.getIsCarrier());
    }

    /** Whether the address is a satellite operator's. On a paid plan. */
    public Optional<Boolean> isSatellite() {
        return Optional.ofNullable(raw.getIsSatellite());
    }

    /** Whether an SSH server answered on the address. On a paid plan. */
    public Optional<Boolean> isSsh() {
        return Optional.ofNullable(raw.getIsSsh());
    }

    /** Whether a mail server answered on the address. On a paid plan. */
    public Optional<Boolean> isSmtp() {
        return Optional.ofNullable(raw.getIsSmtp());
    }

    /** Whether a web server answered on the address, on port 80 or 443. On a paid plan. */
    public Optional<Boolean> isWeb() {
        return Optional.ofNullable(raw.getIsWeb());
    }

    /** Whether an open DNS resolver answered on the address. On a paid plan. */
    public Optional<Boolean> isDnsResolver() {
        return Optional.ofNullable(raw.getIsDnsResolver());
    }

    /** Whether a BitTorrent client was seen on the address in the last 90 days. On a paid plan. */
    public Optional<Boolean> isBittorrent() {
        return Optional.ofNullable(raw.getIsBittorrent());
    }

    public Optional<VpnDetail> vpn() {
        return Optional.ofNullable(raw.getVpn());
    }

    public Optional<ClassDetail> hosting() {
        return Optional.ofNullable(raw.getHosting());
    }

    public Optional<ClassDetail> relay() {
        return Optional.ofNullable(raw.getRelay());
    }

    public Optional<ClassDetail> tor() {
        return Optional.ofNullable(raw.getTor());
    }

    public Optional<ClassDetail> cdn() {
        return Optional.ofNullable(raw.getCdn());
    }

    /**
     * Detail for {@link #isBot()}: whose bot uses the address, the bots it serves, what they do and
     * whether the operator vouches for the address. Empty when it is false. On a paid plan.
     */
    public Optional<BotDetail> bot() {
        return Optional.ofNullable(raw.getBot());
    }

    public Optional<ProxyDetail> resproxy() {
        return Optional.ofNullable(raw.getResproxy());
    }

    public Optional<ProxyDetail> dcproxy() {
        return Optional.ofNullable(raw.getDcproxy());
    }

    public Optional<ProxyDetail> mobproxy() {
        return Optional.ofNullable(raw.getMobproxy());
    }

    /**
     * Detail for {@link #isIspproxy()}: the proxy network, when the address was first and last
     * listed, and how sure we are that it is an ISP proxy. The network's ID is an empty string where
     * unattributed, and the likely one below {@code high} confidence. The confidence is {@code high}
     * where we're sure, {@code medium} where it likely is, and {@code low} where it may be, on
     * evidence too weak to block it on alone. Empty when it is false. On a paid plan.
     */
    public Optional<IspproxyDetail> ispproxy() {
        return Optional.ofNullable(raw.getIspproxy());
    }

    /**
     * Detail for {@link #isPubproxy()}: which end of a proxy the address is, its protocols, and how
     * many ports and proxies it counts at each end. On a paid plan.
     */
    public Optional<PubproxyDetail> pubproxy() {
        return Optional.ofNullable(raw.getPubproxy());
    }

    /** Detail for {@link #isCarrier()}. Empty when it is false. On a paid plan. */
    public Optional<CarrierDetail> carrier() {
        return Optional.ofNullable(raw.getCarrier());
    }

    /** Detail for {@link #isSatellite()}. Empty when it is false. On a paid plan. */
    public Optional<SatelliteDetail> satellite() {
        return Optional.ofNullable(raw.getSatellite());
    }

    /** Detail for {@link #isSsh()}. Empty when it is false. On a paid plan. */
    public Optional<SshDetail> ssh() {
        return Optional.ofNullable(raw.getSsh());
    }

    /** Detail for {@link #isSmtp()}. Empty when it is false. On a paid plan. */
    public Optional<SmtpDetail> smtp() {
        return Optional.ofNullable(raw.getSmtp());
    }

    /**
     * Detail for {@link #isWeb()}: a row per port that answered, lowest first, and an empty list
     * when it is false. On a paid plan.
     */
    public Optional<List<WebDetail>> web() {
        return Optional.ofNullable(raw.getWeb());
    }

    /** Detail for {@link #isDnsResolver()}. Empty when it is false. On a paid plan. */
    public Optional<DnsResolverDetail> dnsResolver() {
        return Optional.ofNullable(raw.getDnsResolver());
    }

    /** Detail for {@link #isBittorrent()}. Empty when it is false. On a paid plan. */
    public Optional<BitTorrentDetail> bittorrent() {
        return Optional.ofNullable(raw.getBittorrent());
    }

    /**
     * Where the address is, on every answer: the country and its currency on
     * every plan, and the region, city and coordinates on a paid one, null on a plan without them.
     * A field your plan includes is an empty string or zero where it is not known.
     */
    public Optional<Location> location() {
        return Optional.ofNullable(raw.getLocation());
    }

    /**
     * The AS announcing the address, on every answer, its country and RPKI status included: 0 where
     * none does. Its {@code getType()} is the kind of network the AS runs, on a paid plan: null on
     * an answer without it (a free key's), which is how an answer without it differs from one naming
     * a type.
     */
    public Optional<Asn> asn() {
        return Optional.ofNullable(raw.getAsn());
    }

    /** The organization the address belongs to. On a paid plan. */
    public Optional<Company> company() {
        return Optional.ofNullable(raw.getCompany());
    }

    /**
     * The name the address's reverse DNS (PTR) record points to, empty when it has none. On every
     * answer.
     */
    public Optional<String> hostname() {
        return Optional.ofNullable(raw.getHostname());
    }

    /** Where to report abuse from the address. On a paid plan. */
    public Optional<AbuseContact> abuse() {
        return Optional.ofNullable(raw.getAbuse());
    }

    /**
     * The verdict on the user agent the lookup sent: the agent it names, its kind, and whether this
     * address bears it out ({@code verified}, {@code spoofed}, {@code unverifiable} or {@code
     * not_bot}). On a plan that answers it. Empty when none was sent, when the plan leaves
     * it out, and on a bogon, which is answered locally.
     */
    public Optional<UserAgentVerdict> userAgent() {
        return Optional.ofNullable(raw.getUserAgent());
    }

    /**
     * {@code false} on every answer the API serves: a key past its organization's quota, or a paid
     * key's overage cap, is refused with a 429 rather than answered. A lookup raises {@link
     * ErrorKind#QUOTA_EXCEEDED} for an answer where it is {@code true} (none is today) and carries
     * it as {@link VPNDetectionException#result()}, so a {@code Result} a call returns reads {@code
     * false} or empty here. Empty on a bogon.
     */
    public Optional<Boolean> capReached() {
        return Optional.ofNullable(raw.getCapReached());
    }

    /**
     * The response exactly as it came off the wire, with its original names.
     *
     * <p>For a bogon this is synthesized locally rather than served.
     */
    public LookupResponse raw() {
        return raw;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof Result)) {
            return false;
        }
        Result that = (Result) other;
        return bogon == that.bogon && Objects.equals(raw, that.raw);
    }

    @Override
    public int hashCode() {
        return Objects.hash(raw, bogon);
    }

    @Override
    public String toString() {
        return "Result{ip=" + ip() + ", isVpn=" + raw.getIsVpn() + ", isBogon=" + bogon + "}";
    }
}

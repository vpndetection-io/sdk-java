# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff. Releases before 6.2.2 are described by their release commits.

## 7.2.0 - 2027-01-01

### Features

- Recognize more crawlers when `allowBots` is on, including Pingbreak and Statusdrift ([`3476b9e`](https://github.com/vpndetection-io/sdk-java/commit/3476b9e6877ddfefd253cb71116f633f900c7870))
- Middleware: recognize three more crawlers ([`a108077`](https://github.com/vpndetection-io/sdk-java/commit/a108077528fde9bb3e150d5b5a4c05df4e17cea7))
- Lookups: say how a residential or mobile proxy matched ([`025ea01`](https://github.com/vpndetection-io/sdk-java/commit/025ea01d6703d997608a95da8ea6919eb773649b))
- Middleware: recognize five more crawlers ([`6127028`](https://github.com/vpndetection-io/sdk-java/commit/6127028aec4495dd869e5b5df7eea88b4f4f0d6b))
- Middleware: recognize 4 more crawlers ([`7beeefa`](https://github.com/vpndetection-io/sdk-java/commit/7beeefa259c8ceb6e393c26cde3f46db0522cd93))
- Middleware: recognize 8 more crawlers ([`21cdd27`](https://github.com/vpndetection-io/sdk-java/commit/21cdd276e200ca8e37bb81df903fae6fa6aae45c))
- Middleware: say when a crawler's agent was withheld from the lookup ([`2512061`](https://github.com/vpndetection-io/sdk-java/commit/25120617edb426097c4a073c8882a504c24e8d6a))
- Middleware: recognize 7 more crawlers ([`44d127d`](https://github.com/vpndetection-io/sdk-java/commit/44d127d140f8f93989bcaff697beb1b7f7cb1a79))
- Middleware: allow_bots sends the agents of 36 more crawlers ([`e6e0a8a`](https://github.com/vpndetection-io/sdk-java/commit/e6e0a8a363677624354d1356d65e8e6bfd8c9299))
- Middleware: allow_bots sends the agents of 5 more crawlers ([`42d9d97`](https://github.com/vpndetection-io/sdk-java/commit/42d9d972114f9a1697b0fb58e4d0ad3db7bced08))
- Middleware: allow_bots sends the agents of 5 more crawlers ([`49e7053`](https://github.com/vpndetection-io/sdk-java/commit/49e7053c757ba00f57e95df83e9be16943524d43))
- Middleware: allowBots sends the agents of 9 more crawlers ([`1f16714`](https://github.com/vpndetection-io/sdk-java/commit/1f1671418845f237d3054b9887c9d8109dead127))
- Middleware: allowBots sends the agents of 7 more crawlers ([`19df403`](https://github.com/vpndetection-io/sdk-java/commit/19df4034d510ba2d533b77003776486182e64c93))
- Middleware: allowBots sends the agents of 4 more crawlers ([`6bb8c52`](https://github.com/vpndetection-io/sdk-java/commit/6bb8c5294ad0fbde564f4336885e4a88cef71f6e))
- Middleware: allowBots sends the agents of 5 more crawlers ([`ccc0742`](https://github.com/vpndetection-io/sdk-java/commit/ccc0742c436f03c5408f47f382cafd3839465414))
- Crawler terms: daum/ and www.deadlinkchecker.com ([`bfe301a`](https://github.com/vpndetection-io/sdk-java/commit/bfe301a5d3bf1abb6c17da7f0f510327442d88cf))
- Crawler terms: nine more bots ([`ab89890`](https://github.com/vpndetection-io/sdk-java/commit/ab8989050dfbe9210a2590d807f92c00e5bb168a))
- Crawler terms: four more bots ([`bdf32e0`](https://github.com/vpndetection-io/sdk-java/commit/bdf32e0b7e1e304806fb9f6d7c8b6d4a9064f510))
- Crawler terms: Adyen and AlertSite ([`137d7c0`](https://github.com/vpndetection-io/sdk-java/commit/137d7c0c188bcae234e8cd89051570a281874c80))
- Crawler terms: seven more bots ([`f78a507`](https://github.com/vpndetection-io/sdk-java/commit/f78a5079d78db0968d8e15a26953a039bb556b18))
- Crawler terms: six more bots ([`27da53e`](https://github.com/vpndetection-io/sdk-java/commit/27da53e4c9f7fdd69e6f769434949c96be8561fc))
- Crawler terms: six more bots ([`c7637e0`](https://github.com/vpndetection-io/sdk-java/commit/c7637e055f4c8094989450a66766326549aeb629))
- Middleware: allowBots sends the User-Agent of 14 more named crawlers ([`c347dd7`](https://github.com/vpndetection-io/sdk-java/commit/c347dd7298e01d7e65d8288d12b521afa1bfff29))
- Middleware: allowBots sends the User-Agent of 8 more named crawlers ([`f918b3f`](https://github.com/vpndetection-io/sdk-java/commit/f918b3ff2761302d7ee915b541c277e6bf0d57f3))
- Middleware: log a refused key and a failing lookup, not only a spent quota ([`bc2d949`](https://github.com/vpndetection-io/sdk-java/commit/bc2d949be2b25c73dcacc77c3dd56ee8af056ada))
- Middleware: warn once when built with no API key ([`f6a58ec`](https://github.com/vpndetection-io/sdk-java/commit/f6a58ec1f40ab85be24e123d8d7f56b9aeec61b8))
- Middleware: report a member your plan leaves out of location, asn or vpn ([`41d0fb8`](https://github.com/vpndetection-io/sdk-java/commit/41d0fb8de3e02d36e6c7403243cb1f7672239175))

### Fixes

- Reject `NaN` in a block rule, including inside a list of alternatives ([`00f3174`](https://github.com/vpndetection-io/sdk-java/commit/00f3174fbc45c64c37eabb19a80c8eda2ae48b7f))
- Ignore `false` and empty alternatives in a block rule, reject an empty list of rules and let a null map clear an earlier rule ([`5662776`](https://github.com/vpndetection-io/sdk-java/commit/5662776c8932b5a338178e92d2e96045adbfbfee))
- Reject an IPv6 address with eight groups and a double colon ([`3f463b3`](https://github.com/vpndetection-io/sdk-java/commit/3f463b36d2a8c627929e44a44c558e07086ff12c))
- Read a forwarded IPv4 address and port enclosed in one pair of brackets ([`f113a67`](https://github.com/vpndetection-io/sdk-java/commit/f113a671064478fc83493176a98c06851f65ba63))
- isBogon: an IPv4 address with a leading zero is no address, so no bogon ([`4784d5d`](https://github.com/vpndetection-io/sdk-java/commit/4784d5d017a58b7b3ac3f60bff369a53fe93929f))
- Batches: refuse a user agent too long for a request once, sending nothing ([`7552943`](https://github.com/vpndetection-io/sdk-java/commit/7552943375cad9667d479857a5a83e047814ae0e))
- Send a lone surrogate in a user agent as U+FFFD ([`b030711`](https://github.com/vpndetection-io/sdk-java/commit/b03071190dd3e4a0c4085fe38efe0a78c76f6768))
- Middleware: a transport's own exception no longer throws out of evaluate ([`a5aaf70`](https://github.com/vpndetection-io/sdk-java/commit/a5aaf706ce67b8e9931f0dfa9b2205f3a74423e0))
- Refuse a base URL with an @ past its host, so the key is not sent elsewhere ([`4d759aa`](https://github.com/vpndetection-io/sdk-java/commit/4d759aa3c0fbb572348226d20ce1c7654fed1352))
- Middleware: read a visitor's address written with its port ([`184770b`](https://github.com/vpndetection-io/sdk-java/commit/184770b6904f27a937eba03c79a7454f26a5ed57))
- Keep a device code and an API key out of printed answers ([`52f879f`](https://github.com/vpndetection-io/sdk-java/commit/52f879f3dc12702c23dbd18d5adf8a2bb4d78f61))
- Keep tokens and the API key out of a printed TokenResponse ([`84cba7c`](https://github.com/vpndetection-io/sdk-java/commit/84cba7c8cedcebff034ac852534828fb3ad9d28b))
- Downloads: hand back only a whole http or https link ([`aeea0e3`](https://github.com/vpndetection-io/sdk-java/commit/aeea0e3118757bf4b4d0439b40b6ea89505bba6e))
- Batches: cut requests by size too, so over-long lines fail alone ([`5c38525`](https://github.com/vpndetection-io/sdk-java/commit/5c3852535f5ae454f632b9a07561a05246b7e2b7))
- An answer that cannot be read carries the status it was served with ([`df112c6`](https://github.com/vpndetection-io/sdk-java/commit/df112c6776d2eb3ccef9a4a4c06ae59f6e6f13d2))
- authorizationUrl leaves out a login in the base URL ([`e6f44a2`](https://github.com/vpndetection-io/sdk-java/commit/e6f44a298810d60741c100435d874afbd944928d))
- Read an IPv4 address with a leading zero as no address ([`02e3da8`](https://github.com/vpndetection-io/sdk-java/commit/02e3da8bdbe922586ebc4895a939ffd12f7d57fc))
- Refuse a lookup answer with any member sent as null ([`f53dd1d`](https://github.com/vpndetection-io/sdk-java/commit/f53dd1d305a2187b81d454c07cd4fa3f0083c351))
- Middleware: say at error level that the base URL is wrong when a lookup answers 404 ([`71ede33`](https://github.com/vpndetection-io/sdk-java/commit/71ede335643834ce24989d03946c300aaee4fef3))
- Middleware: a User-Agent holding a lone surrogate no longer throws out of evaluate ([`3b39acb`](https://github.com/vpndetection-io/sdk-java/commit/3b39acba14a01278317b78879319b111625ed74e))
- Middleware: a null timeout is the default ([`633069e`](https://github.com/vpndetection-io/sdk-java/commit/633069e7b4b217ff09e0697e056870b20a48787a))
- A batch ends its wait when its thread is interrupted ([`b29450f`](https://github.com/vpndetection-io/sdk-java/commit/b29450fa2dbd0449b6726ee25a958f9d3fd0addc))
- Changing an object in an answer no longer changes the next cached one ([`5004b73`](https://github.com/vpndetection-io/sdk-java/commit/5004b7339d6461d9453b42400b93a7ec83ac3359))
- Middleware: a condition on is_bogon matches ([`799dca1`](https://github.com/vpndetection-io/sdk-java/commit/799dca19fe323da76dfaf7709916265bf0f1ccb6))
- Middleware: match a condition written with an enum value, and refuse a term no answer can be compared with ([`d50bfa9`](https://github.com/vpndetection-io/sdk-java/commit/d50bfa9c4ec7cbeeb25b9b89ca2e8306ad3cbd9a))
- Read every answer as UTF-8, whatever the JVM's default charset ([`91576e2`](https://github.com/vpndetection-io/sdk-java/commit/91576e2fbd1c2add144cf5b6934be1b780e2bf1b))
- A base URL that cannot be read keeps its login out of the error, and a port past 65535 is refused ([`e30564f`](https://github.com/vpndetection-io/sdk-java/commit/e30564fb944d8f59b255b20f48d083febec7caa1))
- Refuse a lookup answer with any member sent as null ([`e5ecea5`](https://github.com/vpndetection-io/sdk-java/commit/e5ecea50f6cab6a7e55f3d9a5cc29a14d39b8e00))
- A download link that cannot be fetched fails as server_error, and no error repeats it ([`7ef95e3`](https://github.com/vpndetection-io/sdk-java/commit/7ef95e371ae96463746c6d5790a408f98d2fc645))
- lookup refuses text that is no IP address, with nothing sent ([`4db0c04`](https://github.com/vpndetection-io/sdk-java/commit/4db0c043f36d684957da4446882e51c4e1894a3b))
- Lookup: an IPv6 string with a stray colon at one end is no address ([`a856b91`](https://github.com/vpndetection-io/sdk-java/commit/a856b914fdd8d08c1c419f942b435b2053aec3e2))
- Lookup: an IPv6 address is read as ASCII hex only ([`fb14074`](https://github.com/vpndetection-io/sdk-java/commit/fb1407418a160195c94742e8d21057d021a0ac54))
- Middleware: a link-local peer with its zone is a private address, not a failed lookup ([`f98b1e9`](https://github.com/vpndetection-io/sdk-java/commit/f98b1e9f05a6e11325c59cfa6fa7d70c1a140e2e))
- Builder: a base URL that is no http or https URL is refused where it is set ([`fa348b5`](https://github.com/vpndetection-io/sdk-java/commit/fa348b57d2f6950c40c66a4060ef662747efecfa))
- Cache: one entry for every spelling of an IPv6 address ([`5447f9b`](https://github.com/vpndetection-io/sdk-java/commit/5447f9b3bd68d2529b3305068b9e9de692fc78da))
- Cache: refuse a size or TTL no cache can keep where it is set ([`9e586a3`](https://github.com/vpndetection-io/sdk-java/commit/9e586a389c0610917320aa7ae55ab78739d50f3f))
- Download: a redirect with no usable Location is a retried server error ([`d683423`](https://github.com/vpndetection-io/sdk-java/commit/d683423ce8d9a1f1579fc50dccf4f1b1730cb419))
- Capped answer: say the organization's quota is used up ([`3733589`](https://github.com/vpndetection-io/sdk-java/commit/373358968c952f50fcc3df76376f8f032adf2c62))
- Raise Jackson to 2.23.1 ([`0f026f2`](https://github.com/vpndetection-io/sdk-java/commit/0f026f22de0fab8e9cc7821187c34310961db42d))
- Middleware: a bound with a NaN limit is refused when built ([`4459252`](https://github.com/vpndetection-io/sdk-java/commit/44592529d7f38c700af7df4741d7da8cd3e3560a))
- A zoned IPv6 address is judged without its zone ([`6cd5951`](https://github.com/vpndetection-io/sdk-java/commit/6cd5951628efda0821e001333f9a79ca70e277e7))
- Middleware: warn of a non-public client address once ([`f9afc77`](https://github.com/vpndetection-io/sdk-java/commit/f9afc774367f6f68133f52f1165482985b2175ce))
- Middleware: name a private peer in the warning without its zone ([`4e64b68`](https://github.com/vpndetection-io/sdk-java/commit/4e64b68ed22b1f8e5b3dd986dde23844380dc0eb))
- Middleware: a bound written as a plain map is refused when built ([`6efbb9e`](https://github.com/vpndetection-io/sdk-java/commit/6efbb9ed8fcf1bea7a8446f7a313548f96c561cd))
- Middleware: allowBots remembers only a public address ([`0f09cef`](https://github.com/vpndetection-io/sdk-java/commit/0f09cef20bdfd772583be15f391616030fee4dd0))
- Read the reason beside an empty error message ([`1deb6de`](https://github.com/vpndetection-io/sdk-java/commit/1deb6de07b1708b0dd37caadca1a934794a288df))
- Middleware: with allowBots, a long User-Agent no longer passes a block condition ([`18ad5b4`](https://github.com/vpndetection-io/sdk-java/commit/18ad5b4b3c50cdd68c475e2ca23958b34892df5c))
- Refuse an empty string where a number or a flag belongs ([`fe4bdbf`](https://github.com/vpndetection-io/sdk-java/commit/fe4bdbf2fa5ae06a4959847401e02eda8d392a11))
- Refuse an answer with anything after it but whitespace ([`952b9ad`](https://github.com/vpndetection-io/sdk-java/commit/952b9adbe575543bc6cddb9cfdf70abf0870e677))
- Refuse a null is_vpn or AS type ([`2cb358c`](https://github.com/vpndetection-io/sdk-java/commit/2cb358cfdc6155a3559a6af255342c1310ac7bc1))
- Say the client is closed when a call after close() needs its threads ([`80defc8`](https://github.com/vpndetection-io/sdk-java/commit/80defc8d8f11811067d91beb59ccf194479eb118))

## 7.1.0 - 2026-12-05

### Features

- ISP Proxy IP: is_ispproxy and ispproxy on every answer ([`bd5837d`](https://github.com/vpndetection-io/sdk-java/commit/bd5837dcafed3d038f2b8cc1c24289e46f9b272d))
- Middleware: log a spent quota (429 quota_exceeded) once a minute ([`7ae274f`](https://github.com/vpndetection-io/sdk-java/commit/7ae274fa546211825978001ce941262ed3055660))

## 7.0.0 - 2026-12-01

### Breaking changes

- Raise quota_exceeded for an answer past the organization's allowance ([`3591c9b`](https://github.com/vpndetection-io/sdk-java/commit/3591c9b7cd392a6f76e546c96f76bcf54d55c18d))
- Read a tier, standing, license type, format or outcome the API adds ([`5004b37`](https://github.com/vpndetection-io/sdk-java/commit/5004b3783d5682b9e16c8e06fa94c404b8cab772))
- Re-pin the spec to 2026.11.15: Asn.getAsn() is a Long, so any AS number reads ([`639b518`](https://github.com/vpndetection-io/sdk-java/commit/639b518a9b4b82137cd2629ad216d554fa9dce93))
- Re-pin the spec to 2026.11.21: an AS's country and RPKI status are required, and SatelliteDetail.getAsn() is a Long ([`e87e038`](https://github.com/vpndetection-io/sdk-java/commit/e87e0388fa4bdf2322a912bf7667cac5c367062a))
- Re-pin the spec to 2026.11.25: a bot's and a service's seen days are LocalDate ([`a84eb7f`](https://github.com/vpndetection-io/sdk-java/commit/a84eb7f8fadf48bd3756d3c7ee29be058cd8ef43))

### Features

- Throw a named CappedAnswerException for a capped answer ([`607b53d`](https://github.com/vpndetection-io/sdk-java/commit/607b53d8b7ba71477f754b097db98e7a7d80a490))
- Read a free key's answer past its day's full answers, which has no is_vpn ([`059ab57`](https://github.com/vpndetection-io/sdk-java/commit/059ab57dd9267b7ac01f09a266abb69e418424cf))
- Send a visitor's user agent with a lookup or a batch ([`c5b7a54`](https://github.com/vpndetection-io/sdk-java/commit/c5b7a549dd5a2ae8dc7193f8f215e734cfac8f04))
- Let a verified crawler through the middleware with allowBots ([`95453af`](https://github.com/vpndetection-io/sdk-java/commit/95453af5a09e79b660089503d43f1ac7fa189e6d))
- Middleware: allowBots sends only a crawler's User-Agent, at most four an address ([`855037c`](https://github.com/vpndetection-io/sdk-java/commit/855037c9c78eac4b5c25bc2ae2cf504299623829))
- Match a block condition against a list member when any element matches ([`05bb6ca`](https://github.com/vpndetection-io/sdk-java/commit/05bb6ca4e4f9bbd2637e7e363d3be01e7cbac4d0))
- Read is_bot and bot on every answer, and let a block condition name them ([`bbf681c`](https://github.com/vpndetection-io/sdk-java/commit/bbf681ce7ca55d88fb4a8581af360304ef22492e))
- Read the anycast, network, service, company and abuse members of an answer ([`e296f50`](https://github.com/vpndetection-io/sdk-java/commit/e296f507f2e00f9adc465ccbbe66f99b1f5fe924))
- Let a block condition name an answer's new members ([`ddb61dc`](https://github.com/vpndetection-io/sdk-java/commit/ddb61dc8f3de53858ec6a9e59d919e1cd3dfd52f))
- Read cap_reached past a paid plan's overage cap, and re-pin the spec ([`87f2f98`](https://github.com/vpndetection-io/sdk-java/commit/87f2f98cdd7efa3be46d60aca347348bb8b91490))
- Re-pin the spec to 2026.11.14: is_bogon on every answer, and provider_name beside each provider ([`b960641`](https://github.com/vpndetection-io/sdk-java/commit/b96064176b69677f2768c998de196c32c1838f4a))
- Read the plan's name, what to show beside the key you compare ([`73aff9e`](https://github.com/vpndetection-io/sdk-java/commit/73aff9e8a26bff0aebd47aa66b24ed64f4dd4c03))
- Name the library in every request's User-Agent ([`e073d0b`](https://github.com/vpndetection-io/sdk-java/commit/e073d0b8da46e132dafc7ad9d3478bd1437cef26))

### Fixes

- Re-pin the spec to 2026.11.30: the identity's credential and the member list, and the cap's wording ([`2340925`](https://github.com/vpndetection-io/sdk-java/commit/23409252488ada82a5fdd4da0c319da31672185f))
- Describe the free plan as the API does, and say when is_vpn is absent ([`1ec0169`](https://github.com/vpndetection-io/sdk-java/commit/1ec0169df2ef162556717e4f2d09be29f3edc222))
- Middleware: a bogon's answer reports no missing member ([`0780935`](https://github.com/vpndetection-io/sdk-java/commit/078093525bc216aeb05a19494f9583a808120ab1))
- Say what can end a spent trial's cached answer ([`80eeb80`](https://github.com/vpndetection-io/sdk-java/commit/80eeb804be3aef498401c4f8736d3204b0dee1c2))
- Re-pin the spec to 2026.11.27, and stop calling a spent trial renewed ([`ed7c603`](https://github.com/vpndetection-io/sdk-java/commit/ed7c60337834972df76a08769b53b3b42bc29a5a))
- Read a keyless answer without the AS's type, and report a condition on it ([`1374df8`](https://github.com/vpndetection-io/sdk-java/commit/1374df84853b994604e49006c9b8b07a21ed8c82))
- Re-pin the spec to 2026.11.26: an AS's type and is_bot are a paid plan's ([`48143c6`](https://github.com/vpndetection-io/sdk-java/commit/48143c6d36c016364592faee43af3c8cb6a21781))
- Middleware: a condition on the verdict is no plan gap for a request that sent no agent ([`94dcbe4`](https://github.com/vpndetection-io/sdk-java/commit/94dcbe4982717a9047d0092c7c3bab91e5878a25))
- Say a field is on a paid plan, never every paid plan or Scale and above ([`df8feb9`](https://github.com/vpndetection-io/sdk-java/commit/df8feb9bf0ff735ee88acf17bf663d29f763971b))
- Cache a spent trial's or a reached cap's answer for a minute at most ([`cc0dd91`](https://github.com/vpndetection-io/sdk-java/commit/cc0dd91e98c8c1352ec0772b5a5effc82e1fdae3))
- Re-pin the spec to 2026.11.20 and regenerate ([`476c7a2`](https://github.com/vpndetection-io/sdk-java/commit/476c7a25ad9dd7912f2ff9e377ec2bb5152a73a8))
- Describe the free plan's usage as its trial, with no period ([`4742592`](https://github.com/vpndetection-io/sdk-java/commit/474259244a43d9321ba31633aa67ae627d3f9bf2))
- Re-pin the spec to 2026.11.18: a key over plain HTTP is refused ([`dd67af2`](https://github.com/vpndetection-io/sdk-java/commit/dd67af2f1b97f877049a6e646433d6c284a9ef1f))
- Say that a batch request of one address is answered as its lookup ([`6b0464b`](https://github.com/vpndetection-io/sdk-java/commit/6b0464bf62888742ff5659afe86b4d4884f7d367))
- Re-pin the spec to 2026.11.12: plainer words on the 401 and the batch rate limit ([`d8679ca`](https://github.com/vpndetection-io/sdk-java/commit/d8679ca5fd02ed7c34a2fcef685b9c5068ce4fa0))
- Say Unlimited, the free plan, never the Unlimited tier, and re-pin the spec ([`e2d0c62`](https://github.com/vpndetection-io/sdk-java/commit/e2d0c62390b7273a6932569272bc5c067005f780))
- Say the free plan's daily trial, never a trial key, and re-pin the spec ([`d910407`](https://github.com/vpndetection-io/sdk-java/commit/d91040708482d33ac72af511f068fbe2431e45e2))
- Name the Unlimited tier and its terms, and re-pin the spec ([`917291f`](https://github.com/vpndetection-io/sdk-java/commit/917291f825789d941ab81c34871be3de353d7083))
- Re-pin the spec's 2026.11.11 rebuild: plainer words on lookups without a key ([`553efcc`](https://github.com/vpndetection-io/sdk-java/commit/553efcce44bfd8d4b123a9510ac32af8d3d9c20b))

## 6.13.0 - 2026-11-11

### Features

- Re-pin the spec to 2026.11.11: a lookup without a key answers more ([`fb4e2f1`](https://github.com/vpndetection-io/sdk-java/commit/fb4e2f1fb9f63b62604b3dc40334e0c2c2e979d4))

## 6.12.0 - 2026-11-07

### Features

- Download the build a database.updated webhook names ([`8e5cbc4`](https://github.com/vpndetection-io/sdk-java/commit/8e5cbc48918f2bf917d4ddb0f1505941e1c29fcc))

### Fixes

- Re-pin the spec to 2026.11.05: the download's build parameter ([`219db9b`](https://github.com/vpndetection-io/sdk-java/commit/219db9b430cd9139fe6b5fc2f9cd992409927165))

## 6.11.1 - 2026-11-07

### Fixes

- End the device poll at its deadline without asking again ([`50e834e`](https://github.com/vpndetection-io/sdk-java/commit/50e834e371de0d65f1d9ddb79cb393ec3e29aaaa))

## 6.11.0 - 2026-11-02

### Features

- Stop passing httpclient and httpmime to consumers ([`2807b5a`](https://github.com/vpndetection-io/sdk-java/commit/2807b5a4106adeb5a065e68d9412b20d7e8b293d))

## 6.10.1 - 2026-10-30

### Fixes

- Refuse a negative retry count per call ([`009a53c`](https://github.com/vpndetection-io/sdk-java/commit/009a53cde0ad1133163a331a13263db8e3bf54e6))

## 6.10.0 - 2026-10-26

### Features

- Add oauth().register, dynamic client registration ([`0b36e08`](https://github.com/vpndetection-io/sdk-java/commit/0b36e08149e00dc7dd12698ae84256db4bc8face))

### Fixes

- Re-pin the spec to 2026.10.25: Retry-After on myip's 429 ([`5aa8e2f`](https://github.com/vpndetection-io/sdk-java/commit/5aa8e2fa71779e889bc9c0e2fee07422cdf3bd6f))
- Refuse an API key holding a character outside ASCII ([`0fb5c7f`](https://github.com/vpndetection-io/sdk-java/commit/0fb5c7f6fe6a83066144fa07509918809f77ef36))
- Read dates as RFC 3339 alone, and refuse a null or an unknown license type ([`c150e0a`](https://github.com/vpndetection-io/sdk-java/commit/c150e0aa6799cebcf0f4bbcaec33c5d0b6cdd77d))

## 6.9.1 - 2026-10-24

### Fixes

- Match a block condition on location and asn ([`51806d6`](https://github.com/vpndetection-io/sdk-java/commit/51806d6cc688cbad5fabe5d993c063e1a5fa955e))

## 6.9.0 - 2026-10-20

### Features

- Add location() and asn() to lookup results, a bogon's included ([`2e6643f`](https://github.com/vpndetection-io/sdk-java/commit/2e6643fd2c68d30e03fa02d8bee4b2a2453f35f2))
- Read open on databases and downloads, and mark vpn.method deprecated ([`66b5f85`](https://github.com/vpndetection-io/sdk-java/commit/66b5f85ae62c6bbb2005274dc045baf766ae7123))

## 6.8.0 - 2026-10-20

### Fixes

- Re-pin the spec to 2026.10.19: client_id_issued_at is 64-bit ([`f93be4e`](https://github.com/vpndetection-io/sdk-java/commit/f93be4e147ef133b76f3671f4d88b91900e7022d))

## 6.7.0 - 2026-10-19

### Features

- Re-pin the spec to 2026.10.18: num_ports and num_proxies in the pubproxy detail ([`9da744c`](https://github.com/vpndetection-io/sdk-java/commit/9da744c535a263bfa24a9c2b11b61a7330826992))

## 6.6.0 - 2026-10-18

### Features

- Re-pin the spec to 2026.10.18: isPubproxy and the pubproxy detail ([`ec176e8`](https://github.com/vpndetection-io/sdk-java/commit/ec176e82d3925e90c66dfa00dd2591b22ae2ea77))

### Fixes

- Retry an answer a call cannot read, as a server error with its status ([`94a2128`](https://github.com/vpndetection-io/sdk-java/commit/94a21281a0762a753fe4052914f04f4a64a3d571))

## 6.5.0 - 2026-10-17

### Features

- Re-pin the spec to 2026.10.16: dynamic client registration ([`a21b5f1`](https://github.com/vpndetection-io/sdk-java/commit/a21b5f191487f0082f3671292bd0f093b866624b))

### Fixes

- Read Retry-After as digits or an RFC 9110 date in GMT ([`448de99`](https://github.com/vpndetection-io/sdk-java/commit/448de99114c2bb55cb364c5a991f9e11d1e3b14b))
- Trim the API key, and refuse one holding a control character ([`61b3fa0`](https://github.com/vpndetection-io/sdk-java/commit/61b3fa07fde357bb0ce396e3f87f26f4f8f77138))

## 6.4.2 - 2026-10-16

### Fixes

- Re-pin the spec to 2026.10.15: descriptions in US spelling ([`b13eed5`](https://github.com/vpndetection-io/sdk-java/commit/b13eed58dc72de1e4ac8ec264c51bb338e7a2178))

## 6.4.1 - 2026-10-10

### Fixes

- Re-pin the spec to 2026.10.09: rotating a key needs apikeys.reveal ([`f2543a8`](https://github.com/vpndetection-io/sdk-java/commit/f2543a8675a17366040fc2985e6a7ef3a03a5d1b))

## 6.4.0 - 2026-10-04

### Features

- Add the authorization code sign-in, with PKCE ([`4f7d4f8`](https://github.com/vpndetection-io/sdk-java/commit/4f7d4f8d6933221060964696c1191decf3ac33cb))

### Fixes

- Wait out a Retry-After too long to count on the backoff ([`ac7e58c`](https://github.com/vpndetection-io/sdk-java/commit/ac7e58c6bb96346840684651be0f1865011a4560))
- Never sleep the device poll past its deadline ([`df6f999`](https://github.com/vpndetection-io/sdk-java/commit/df6f999a1b6489c5ffdb018d9a2c731dccabb6da))
- Re-pin the spec to 2026.10.03: metadata needs no license ([`7480966`](https://github.com/vpndetection-io/sdk-java/commit/7480966c0ff233cfdd48510f8e254717ccdc805f))

## 6.3.3 - 2026-10-01

### Fixes

- Raise jackson to 2.22.3, past two denial-of-service advisories ([`ed2bf78`](https://github.com/vpndetection-io/sdk-java/commit/ed2bf78c83367e0292241c4b74e326d7b4d25020))

## 6.3.2 - 2026-09-30

### Fixes

- Share one request per address among concurrent lookups and batches ([`9c5ac04`](https://github.com/vpndetection-io/sdk-java/commit/9c5ac04f6591cb7a7b2a97653409742fac25bcee))

## 6.3.1 - 2026-09-30

### Fixes

- Judge an IPv4-mapped address as the IPv4 address it carries ([`5d8920f`](https://github.com/vpndetection-io/sdk-java/commit/5d8920f104f19dae44e85d0ec3decf8cb0d87edb))
- Recognize 26 more reserved ranges as bogons, as the API does ([`f6de374`](https://github.com/vpndetection-io/sdk-java/commit/f6de37426c1fdc336919eb1c64a038da39bf0ba3))

## 6.3.0 - 2026-09-27

### Features

- Re-pin the spec to 2026.09.26, adding clientIdMetadataDocumentSupported ([`7b8dd55`](https://github.com/vpndetection-io/sdk-java/commit/7b8dd555dc09ecc6c75a42e05c7a58a9c995caa7))

## 6.2.2 - 2026-09-22

### Fixes

- Re-pin the spec to 2026.09.21, and regenerate ([`784e836`](https://github.com/vpndetection-io/sdk-java/commit/784e83681098671c013325d25f8cc5eeaaee0da0))

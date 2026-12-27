"""
Comprehensive Bug Bounty & Defensive Edge-Case Scenario Catalog for BugHunter AI.
Maps Common, Uncommon, Rare, and Edge-Case security scenarios across domains,
supporting tech-stack matching, triage filtering, and defensive remediation.
"""

from __future__ import annotations

from typing import Iterable


def _s(
    sid: str,
    title: str,
    category: str,
    rarity: str,
    tech_tags: tuple[str, ...],
    auto_check: str,
    signal: str,
    remediation: str,
    owasp_cwe: str,
) -> dict:
    return {
        "id": sid,
        "title": title,
        "category": category,
        "rarity": rarity,
        "tech_tags": list(tech_tags),
        "auto_check": auto_check,
        "signal": signal,
        "remediation": remediation,
        "owasp_cwe": owasp_cwe,
    }


SCENARIO_CATALOG: list[dict] = [
    # ── Auth, Sessions, OAuth2/OIDC, SAML, JWT & PKI (34) ────────────────────
    _s("AUTH-01", "Sequential / Numeric IDOR", "auth", "common", ("api", "rest"), "",
       "Test Account B reads or mutates object ID owned by Test Account A with HTTP 200.",
       "Enforce server-side object ownership checks on every CRUD route.", "A01:2021 / CWE-639"),
    _s("AUTH-02", "Function-Level Authorization Gap (BFLA)", "auth", "common", ("api", "admin"), "",
       "Low-privilege token invokes admin-only POST/PUT/DELETE endpoint blocked only in UI.",
       "Enforce central role/permission middleware on every state-changing endpoint.", "A01:2021 / CWE-285"),
    _s("AUTH-03", "Cross-Tenant Nested Child Reference IDOR", "auth", "uncommon", ("api", "openfga", "saas"), "",
       "Parent Org B request references Org A child resource UUID (e.g., requestId) without tuple validation.",
       "Validate ownership and OpenFGA/RBAC tuples for every referenced child ID.", "A01:2021 / CWE-639"),
    _s("AUTH-04", "Secondary Export/PDF Endpoint IDOR", "auth", "uncommon", ("api", "saas", "pdf"), "",
       "Primary route checks tenant ownership while /export, /pdf, or /receipt omits tenant filter.",
       "Share centralized authorization service across primary and export/report routes.", "A01:2021 / CWE-639"),
    _s("AUTH-05", "Null-Claim DB Match Tenant Override", "auth", "rare", ("java", "postgres", "oauth"), "",
       "Missing claim (jti/sub=null) matches unbound row via IS NULL query overwriting another session.",
       "Reject null lookup identifiers before querying persistence adapters.", "A01:2021 / CWE-287"),
    _s("AUTH-06", "Partial Step-Up MFA / AAL2 Enforcement", "auth", "edge", ("oidc", "keycloak", "auth"), "",
       "UI forces AAL2/TOTP while backing API PATCH/POST sub-route still accepts AAL1 token.",
       "Enforce acr/amr step-up policy directly in backend resource authorization.", "A07:2021 / CWE-306"),
    _s("AUTH-07", "Missing Session Cookie Hardening Flags", "auth", "common", ("web", "session"), "posture_audit",
       "Session cookie lacks Secure, HttpOnly, or SameSite attributes in Set-Cookie header.",
       "Set Secure; HttpOnly; SameSite=Lax (or Strict) on all sensitive cookies.", "A02:2021 / CWE-614"),
    _s("AUTH-08", "State-Changing CSRF Missing Protection", "auth", "common", ("web", "form", "session"), "",
       "Mutating cookie-authenticated form or endpoint lacks CSRF token and Origin verification.",
       "Use anti-CSRF tokens, SameSite=Lax/Strict cookies, and strict Origin checks.", "A01:2021 / CWE-352"),
    _s("AUTH-09", "Sibling Subdomain Cookie Tossing", "auth", "uncommon", ("web", "session", "cdn"), "",
       "Wildcard Domain=.example.com cookie allows compromised sibling subdomain to clobber CSRF/sid.",
       "Use __Host- cookie prefix (Host-only, Secure, Path=/) and avoid wildcard Domain.", "A05:2021 / CWE-1275"),
    _s("AUTH-10", "Content-Type Switch CSRF Bypass", "auth", "uncommon", ("api", "node", "express"), "",
       "JSON endpoint skips CSRF expecting preflight, yet parses text/plain body as JSON.",
       "Enforce strict Content-Type == application/json check before body parsing.", "A01:2021 / CWE-352"),
    _s("AUTH-11", "Session Fixation Across Login", "auth", "rare", ("web", "session"), "",
       "Pre-login session identifier remains identical after authentication or privilege change.",
       "Regenerate session identifier immediately on authentication and step-up.", "A07:2021 / CWE-384"),
    _s("AUTH-12", "Cross-Microservice Token Revocation Lag", "auth", "edge", ("jwt", "microservices"), "",
       "Deleted/logged-out account JWT continues working in downstream services until exp.",
       "Propagate short-TTL revocation list or introspect stateful token IDs centrally.", "A07:2021 / CWE-613"),
    _s("AUTH-13", "Permissive OAuth redirect_uri Matching", "auth", "common", ("oauth", "oidc"), "",
       "Authorization server accepts prefix/substring redirect_uri allowing code forwarding.",
       "Require exact URI string match against pre-registered client redirect_uris.", "A01:2021 / CWE-601"),
    _s("AUTH-14", "Unbound HTTPS or Dot-Scheme redirect_uri", "auth", "uncommon", ("oauth", "oidc", "java"), "",
       "Validator allows arbitrary https:// domains or generic dot-schemes per request.",
       "Bind allowed redirect URIs strictly per client_id configuration.", "A01:2021 / CWE-601"),
    _s("AUTH-15", "Missing OAuth state Verification (Login CSRF)", "auth", "uncommon", ("oauth", "oidc"), "",
       "Callback accepts OAuth code without matching per-session cryptographic state token.",
       "Generate and verify high-entropy session-bound state on every OAuth flow.", "A01:2021 / CWE-352"),
    _s("AUTH-16", "PKCE Downgrade to plain or Optional Verifier", "auth", "uncommon", ("oauth", "oidc", "mobile"), "",
       "Authorization endpoint permits code_challenge_method=plain or token skips code_verifier.",
       "Mandate S256 PKCE only and fail closed if code_verifier is missing.", "A07:2021 / CWE-287"),
    _s("AUTH-17", "OAuth Token Endpoint Attestation / Client Binding Gap", "auth", "rare", ("oauth", "oidc", "java"), "",
       "Token endpoint omits Client-Attestation PoP check or client_id binding against auth session.",
       "Verify Client-Attestation, PoP, and session client_id equality on /token.", "A07:2021 / CWE-287"),
    _s("AUTH-18", "Open Redirect Chained Fragment Token Leak", "auth", "rare", ("oauth", "web"), "",
       "Valid redirect_uri chains through internal open redirect preserving #access_token fragments.",
       "Eliminate open redirects on trusted RP domains and avoid implicit flow.", "A01:2021 / CWE-601"),
    _s("AUTH-19", "Exposed OIDC Dynamic Client Registration", "auth", "edge", ("oidc", "keycloak"), "audit_exposed_paths",
       "/.well-known/openid-configuration exposes active unauthenticated registration_endpoint.",
       "Disable public dynamic client registration or require initial access tokens.", "A05:2021 / CWE-284"),
    _s("AUTH-20", "DPoP / c_nonce Replay Window", "auth", "edge", ("oauth", "dpop", "jwt"), "",
       "Single-use nonce checker is null/disabled allowing DPoP proof reuse within TTL.",
       "Enforce atomic consume-once jti/nonce cache across distributed nodes.", "A07:2021 / CWE-294"),
    _s("AUTH-21", "JWT alg=none or Unverified Signature", "auth", "common", ("jwt", "api"), "",
       "Service decodes JWT payload claims before verifying signature or accepts alg=none.",
       "Enforce explicit asymmetric algorithm allowlist before trusting claims.", "A02:2021 / CWE-347"),
    _s("AUTH-22", "JWT Key Confusion (RS256 to HS256)", "auth", "uncommon", ("jwt", "api"), "",
       "Verifier accepts HS256 header and verifies MAC using public RSA/EC key bytes.",
       "Pin verification algorithm strictly by server policy, never from JWT header.", "A02:2021 / CWE-327"),
    _s("AUTH-23", "JWT Unvalidated jku / x5u URL Fetching", "auth", "uncommon", ("jwt", "ssrf"), "",
       "JWT verifier fetches remote JWKS/certificate from attacker-supplied jku/x5u header.",
       "Ignore jku/x5u or constrain exclusively to pinned trusted origins.", "A10:2021 / CWE-918"),
    _s("AUTH-24", "JWT kid Header Traversal or SQL Lookup", "auth", "uncommon", ("jwt", "api"), "",
       "kid claim used unsanitized in filesystem key path or database query.",
       "Validate kid against strict UUID/alphanumeric regex and map via lookup table.", "A03:2021 / CWE-22"),
    _s("AUTH-25", "Nullable iat/exp/challenge Claims Bypass or NPE", "auth", "rare", ("jwt", "java"), "",
       "Missing iat triggers 500 NPE before validator, or missing challenge/exp silently passes.",
       "Null-check claims explicitly and fail closed when required claims are absent.", "A07:2021 / CWE-287"),
    _s("AUTH-26", "SAML XML Signature Wrapping & Comment Truncation", "auth", "rare", ("saml", "sso"), "",
       "Signature checks signed Assertion while parser extracts NameID split by XML comment.",
       "Canonicalize XML strictly, reject comments in NameID, and bind node references.", "A02:2021 / CWE-347"),
    _s("AUTH-27", "Duplicate SAML Callback Session Error Poisoning", "auth", "edge", ("saml", "java"), "",
       "Replayed SAML response causes error handler to overwrite or crash completed session (500).",
       "Make ACS callback storage idempotent once authentication outcome is finalized.", "A04:2021 / CWE-362"),
    _s("AUTH-28", "Single-Use Nonce Consumed Before Signature Check", "auth", "edge", ("oauth", "jwt", "crypto"), "",
       "Handler deletes valid c_nonce before verifySignature(), letting invalid probes burn nonces.",
       "Perform signature and claim validation prior to atomic nonce consumption.", "A04:2021 / CWE-841"),
    _s("AUTH-29", "Unsanitized CSR Extension Copying by CA", "auth", "uncommon", ("pki", "x509"), "",
       "Issuing CA copies requester BasicConstraints(CA:TRUE), SAN, or EKU verbatim from CSR.",
       "Discard untrusted CSR extensions and construct certificate profile from DB state.", "A02:2021 / CWE-295"),
    _s("AUTH-30", "PKIX Revocation Disabled & Self-Signed Flag Leak", "auth", "uncommon", ("pki", "x509", "java"), "",
       "Certificate validator sets revocationEnabled=false or permits dev self-signed trust anchors.",
       "Enable OCSP/CRL revocation checking and enforce non-self-signed roots in prod.", "A02:2021 / CWE-295"),
    _s("AUTH-31", "X.509 KeyUsage Array Bounds Crash", "auth", "rare", ("pki", "x509", "java"), "",
       "Certificate parser indexes getKeyUsage()[5] without array length guard causing HTTP 500.",
       "Check array length and non-null before indexing X.509 extension bit arrays.", "A05:2021 / CWE-125"),
    _s("AUTH-32", "Unicode NFKC Pre-Hijacking & Case Collisions", "auth", "edge", ("auth", "unicode", "saas"), "",
       "Unicode homoglyph/NFKC normalization after uniqueness check collides with victim account.",
       "Normalize identifiers (NFKC + lowercase) prior to uniqueness check and storage.", "A07:2021 / CWE-172"),
    _s("AUTH-33", "Phone/Email Canonicalization Drift in OTP Limits", "auth", "edge", ("auth", "mobile", "otp"), "",
       "+92300... vs 0300... bypasses per-phone OTP rate limits while resolving to same account.",
       "Normalize phone numbers to canonical E.164 prior to throttling and lookup.", "A07:2021 / CWE-307"),
    _s("AUTH-34", "Password Reset Link Host Header Injection", "auth", "edge", ("auth", "web", "proxy"), "audit_reverse_proxy_headers",
       "Reset link uses incoming Host or X-Forwarded-Host instead of configured canonical base URL.",
       "Construct password reset URLs exclusively from trusted server configuration.", "A05:2021 / CWE-640"),

    # ── API Gateways, JSON Parsers, GraphQL & WebSockets (27) ────────────────
    _s("API-01", "Exposed OpenAPI / Swagger / Kong Admin Routes", "api_gateway", "common", ("api", "kong", "swagger"), "audit_exposed_paths",
       "/swagger.json, /v3/api-docs, /actuator/health, or gateway admin port publicly reachable.",
       "Disable public API specs in production and isolate admin ports on internal network.", "A05:2021 / CWE-200"),
    _s("API-02", "HTTP Verb Tampering & Method Override Bypass", "api_gateway", "common", ("api", "proxy"), "audit_http_methods",
       "Route restricts GET/POST, while HEAD or X-HTTP-Method-Override executes protected logic.",
       "Apply ACLs across all HTTP methods and disable untrusted method-override headers.", "A01:2021 / CWE-650"),
    _s("API-03", "Reverse Proxy Path Normalization Traversal", "api_gateway", "uncommon", ("kong", "nginx", "envoy"), "",
       "/public/../admin resolves past gateway prefix ACL when path normalization differs.",
       "Normalize and canonicalize paths at edge proxy before matching route ACL rules.", "A01:2021 / CWE-22"),
    _s("API-04", "Matrix / Semicolon Path Parameter ACL Bypass", "api_gateway", "uncommon", ("nginx", "java", "spring"), "",
       "Proxy treats /admin;.css as static extension while Spring strips ;.css and routes /admin.",
       "Block semicolons in URL path prefixes at edge or disable matrix variable stripping.", "A01:2021 / CWE-436"),
    _s("API-05", "Encoded Slash %2f Double-Decoding Differential", "api_gateway", "uncommon", ("nginx", "apache", "proxy"), "",
       "Gateway preserves %2f across ACL check while backend framework decodes %2f into /.",
       "Reject encoded path separators (%2f, %5c) consistently across proxy and origin.", "A01:2021 / CWE-22"),
    _s("API-06", "Hop-by-Hop Header Stripping & Spoofed Kong Headers", "api_gateway", "rare", ("kong", "proxy", "microservices"), "",
       "Connection header strips internal security headers, or client sets X-Consumer-ID directly.",
       "Strip untrusted identity/hop-by-hop headers at ingress before gateway plugin runs.", "A01:2021 / CWE-436"),
    _s("API-07", "Trailing Dot or Port Host-Header Routing Bypass", "api_gateway", "rare", ("nginx", "cloudflare", "envoy"), "",
       "Host: api.example.com. misses exact WAF virtual-host ACL while matching origin wildcard.",
       "Canonicalize Host header by stripping trailing dots and rejecting unknown vhosts.", "A05:2021 / CWE-436"),
    _s("API-08", "X-Original-URL / X-Rewrite-URL ACL Override", "api_gateway", "edge", ("nginx", "iis", "proxy"), "",
       "Proxy permits GET / while backend framework routes internal /admin from X-Original-URL.",
       "Disable framework X-Original-URL / X-Rewrite-URL handling or strip at reverse proxy.", "A01:2021 / CWE-284"),
    _s("API-09", "JSON Mass Assignment / Over-Posting", "api_gateway", "common", ("api", "node", "rails", "laravel"), "",
       "Submitting undocumented role, balance, or isVerified fields mutates protected DB columns.",
       "Bind incoming JSON strictly through explicit allowlisted DTO schemas.", "A01:2021 / CWE-915"),
    _s("API-10", "Excessive Data Exposure in API Lists", "api_gateway", "common", ("api", "rest", "mongodb"), "",
       "API returns sensitive model columns (OTP, hash, coordinates) filtered only in UI.",
       "Project explicit safe response DTO fields at API serialization layer.", "A01:2021 / CWE-213"),
    _s("API-11", "Duplicate JSON Key Parser Discrepancy", "api_gateway", "uncommon", ("api", "waf", "microservices"), "",
       "WAF inspects first JSON key while downstream Node/Python JSON parser honors last duplicate.",
       "Reject payloads containing duplicate JSON keys at gateway JSON schema validator.", "A05:2021 / CWE-436"),
    _s("API-12", "Case-Insensitive Struct Binding Mismatch", "api_gateway", "uncommon", ("go", "api", "waf"), "",
       "Middleware filters lowercase key while Go encoding/json matches UserID case-insensitively.",
       "Use strict case-sensitive JSON key validation matching downstream binder.", "A05:2021 / CWE-436"),
    _s("API-13", "JSON Array vs Scalar Type Confusion", "api_gateway", "uncommon", ("node", "mongodb", "api"), "",
       "Replacing string field with array/object crashes validator (500) or alters query logic.",
       "Validate strict JSON primitive types (string/number/bool) via JSON Schema.", "A03:2021 / CWE-843"),
    _s("API-14", "Null Byte \\u0000 Truncation & Postgres 500", "api_gateway", "rare", ("postgres", "node", "api"), "",
       "Embedded \\u0000 truncates filename/string in C layer or leaks SQL error in PostgreSQL.",
       "Strip or reject NUL bytes cleanly at API validation boundary.", "A03:2021 / CWE-158"),
    _s("API-15", "Server/Client Prototype Pollution (__proto__)", "api_gateway", "rare", ("node", "express", "javascript"), "",
       "Deep-merge copies __proto__ or constructor.prototype properties onto Object.prototype.",
       "Block __proto__/constructor/prototype keys and use Object.create(null) maps.", "A03:2021 / CWE-1321"),
    _s("API-16", "Scientific Notation & Signed Int Overflow on Quotas", "api_gateway", "edge", ("api", "fintech"), "",
       "1e-7 or 2147483648 bypasses positive bounds check or wraps signed 32-bit counter.",
       "Use Decimal/arbitrary-precision types and explicit min/max range enforcement.", "A04:2021 / CWE-190"),
    _s("API-17", "GraphQL Introspection & GraphiQL Exposed", "api_gateway", "common", ("graphql", "api"), "audit_exposed_paths",
       "Production /graphql responds to __schema introspection exposing internal mutations.",
       "Disable GraphQL introspection and interactive GraphiQL consoles in production.", "A05:2021 / CWE-200"),
    _s("API-18", "GraphQL Field Suggestions Leaking Schema", "api_gateway", "uncommon", ("graphql",), "",
       "Even with introspection disabled, typo errors reveal hidden fields ('Did you mean...?').",
       "Disable schema field suggestion hints in GraphQL production error formatter.", "A05:2021 / CWE-209"),
    _s("API-19", "GraphQL Nested Child Resolver Missing Authz", "api_gateway", "uncommon", ("graphql", "api"), "",
       "Root query authenticates caller while nested node/edge resolver lacks tenant checks.",
       "Enforce object authorization inside every GraphQL resolver and data loader.", "A01:2021 / CWE-639"),
    _s("API-20", "GraphQL Alias / Batch Rate-Limit Amplification", "api_gateway", "uncommon", ("graphql", "otp"), "",
       "One HTTP POST packs hundreds of aliased verifyOtp/login mutations bypassing HTTP limits.",
       "Cap query depth, alias count, complexity cost, and per-resolver mutation rate.", "A04:2021 / CWE-770"),
    _s("API-21", "GraphQL Circular Fragment Amplification", "api_gateway", "rare", ("graphql",), "",
       "Self-referential fragments trigger exponential AST/execution expansion in single request.",
       "Enforce strict query depth/complexity limits and disable circular fragments.", "A05:2021 / CWE-400"),
    _s("API-22", "GraphQL GET Mutation CSRF & CDN Caching", "api_gateway", "edge", ("graphql", "cdn"), "",
       "GET /graphql executes mutation without CSRF token or gets cached at CDN.",
       "Disallow mutations over HTTP GET and set Cache-Control: no-store on GraphQL.", "A01:2021 / CWE-352"),
    _s("API-23", "Cross-Site WebSocket Hijacking (CSWSH)", "api_gateway", "common", ("websocket", "realtime"), "",
       "WebSocket upgrade authenticates via cookie and ignores untrusted Origin header.",
       "Validate Origin strictly on handshake and bind CSRF/token auth to upgrades.", "A01:2021 / CWE-1385"),
    _s("API-24", "WebSocket Per-Message Channel IDOR", "api_gateway", "uncommon", ("websocket", "realtime"), "",
       "Authenticated socket subscribes to another user/ride channel without message authz.",
       "Authorize user permission on every channel subscribe and message event.", "A01:2021 / CWE-639"),
    _s("API-25", "Stale Revoked Session Persisting on Open WebSocket", "api_gateway", "rare", ("websocket", "jwt"), "",
       "Long-lived WebSocket continues pushing live updates after user logout or token revocation.",
       "Terminate active sockets on logout/revocation and re-validate TTL periodically.", "A07:2021 / CWE-613"),
    _s("API-26", "Source Map (.js.map) Route & Staging Leak", "api_gateway", "edge", ("react", "javascript", "spa"), "audit_security_rules",
       "HTML/JS emits sourceMappingURL referencing unminified internal source and test endpoints.",
       "Exclude .js.map files and sourceMappingURL headers from public production deploys.", "A05:2021 / CWE-540"),
    _s("API-27", "Permissive CORS Regex & Reflected null Origin", "api_gateway", "edge", ("cors", "api"), "posture_audit",
       "Unescaped regex dot or reflected Origin: null paired with Allow-Credentials: true.",
       "Anchor CORS allowlist domains strictly with escaped dots and reject null Origin.", "A01:2021 / CWE-942"),

    # ── Cache Poisoning, Request Smuggling, CDN/Cloudflare & Takeover (20) ────
    _s("CACHE-01", "Unkeyed X-Forwarded-Host / Host Reflection", "cache_smuggling", "common", ("cdn", "cloudflare", "proxy"), "audit_reverse_proxy_headers",
       "Response HTML/Location reflects X-Forwarded-Host domain without including it in cache key.",
       "Ignore untrusted forwarding headers or include canonical Host in cache policy.", "A05:2021 / CWE-349"),
    _s("CACHE-02", "Missing Cache-Control: no-store on Auth Routes", "cache_smuggling", "common", ("web", "auth", "cdn"), "audit_security_rules",
       "Sensitive account/login/token endpoint returns cacheable or absent Cache-Control.",
       "Emit Cache-Control: no-store, no-cache on all authenticated and auth endpoints.", "A05:2021 / CWE-525"),
    _s("CACHE-03", "Web Cache Deception via Static Suffix", "cache_smuggling", "uncommon", ("cdn", "cloudflare"), "",
       "/api/profile/nonexistent.css serves dynamic JSON while CDN caches response under .css.",
       "Cache only by Content-Type and explicit static routes; reject trailing fake files.", "A01:2021 / CWE-525"),
    _s("CACHE-04", "Unkeyed X-Forwarded-Scheme Redirect Poisoning", "cache_smuggling", "uncommon", ("cdn", "proxy"), "",
       "X-Forwarded-Scheme: http causes cached 301 redirect loop or HTTP downgrade links.",
       "Restrict forwarding headers solely to trusted upstream proxy CIDRs.", "A05:2021 / CWE-349"),
    _s("CACHE-05", "Unkeyed Tracking Parameter / Delimiter Cache Key Split", "cache_smuggling", "uncommon", ("cdn", "varnish", "cloudflare"), "",
       "CDN drops utm_* or semicolon-delimited key segment while backend renders it in page.",
       "Escape all rendered query parameters regardless of CDN cache-key stripping rules.", "A05:2021 / CWE-349"),
    _s("CACHE-06", "Error Page (400/404) Cache Poisoning", "cache_smuggling", "rare", ("cdn", "proxy"), "",
       "CDN caches transient 400 response induced by oversized header or method override.",
       "Never cache 4xx/5xx error pages for unkeyed request headers.", "A05:2021 / CWE-349"),
    _s("CACHE-07", "Fat GET Request Body Cache Poisoning", "cache_smuggling", "edge", ("cdn", "express", "graphql"), "",
       "CDN caches GET keyed by URL while origin reads override params from GET body.",
       "Reject GET requests containing bodies at proxy and origin layers.", "A05:2021 / CWE-444"),
    _s("SMUG-01", "CL.TE / TE.CL HTTP/1.1 Desync Indicators", "cache_smuggling", "uncommon", ("proxy", "cdn", "http1"), "",
       "Proxy and origin disagree on Content-Length vs Transfer-Encoding framing precedence.",
       "Enforce HTTP/2 end-to-end or reject ambiguous CL+TE framing at ingress.", "A05:2021 / CWE-444"),
    _s("SMUG-02", "Obfuscated Transfer-Encoding Parser Split (TE.TE)", "cache_smuggling", "uncommon", ("proxy", "http1"), "",
       "Non-standard whitespace or duplicate Transfer-Encoding accepted inconsistently by origin.",
       "Normalize and strictly reject non-RFC Transfer-Encoding headers at edge.", "A05:2021 / CWE-444"),
    _s("SMUG-03", "HTTP/2 Downgrade Request Smuggling (H2.CL/H2.TE)", "cache_smuggling", "rare", ("http2", "cdn", "proxy"), "",
       "H2 frontend downgrades to HTTP/1.1 without stripping mismatched content-length or CRLF.",
       "Validate H2 pseudo-headers strictly and disallow downstream connection reuse on errors.", "A05:2021 / CWE-444"),
    _s("SMUG-04", "Upgrade: h2c Tunneling Past Gateway ACLs", "cache_smuggling", "edge", ("proxy", "kong", "nginx"), "",
       "Reverse proxy blindly forwards Upgrade: h2c, establishing uninspected H2 cleartext stream.",
       "Strip Connection and Upgrade headers unless explicitly allowed for WebSockets.", "A01:2021 / CWE-444"),
    _s("CLOUD-01", "Cloudflare Origin IP Leak via MX / SPF Records", "cloud_dns", "common", ("cloudflare", "dns", "mail"), "audit_cloudflare_origin_exposure",
       "Apex is Cloudflare-proxied while MX or SPF (ip4/a/mx) resolves directly to origin IP.",
       "Isolate outbound mail onto dedicated relays and restrict origin ingress to Cloudflare IPs.", "A05:2021 / CWE-200"),
    _s("CLOUD-02", "Unproxied Origin Subdomains Behind Cloudflare", "cloud_dns", "common", ("cloudflare", "dns"), "audit_cloudflare_origin_exposure",
       "Subdomains (direct, origin, dev, *test*) resolve directly to origin IP without proxy.",
       "Proxy all public hostnames through Cloudflare or move internal hosts behind Zero Trust.", "A05:2021 / CWE-284"),
    _s("CLOUD-03", "Certificate Transparency / Historical Origin Exposure", "cloud_dns", "uncommon", ("cloudflare", "crtsh"), "audit_cloudflare_origin_exposure",
       "Historical IP from crt.sh responds to direct HTTP requests for Host: target.",
       "Enable Authenticated Origin Pulls (mTLS) and rotate exposed origin IPs.", "A05:2021 / CWE-200"),
    _s("CLOUD-04", "IPv6 Dual-Stack Origin Firewall Bypass", "cloud_dns", "edge", ("cloudflare", "ipv6", "firewall"), "analyze_dns_records_cloudflare",
       "IPv4 firewall blocks direct origin access while IPv6 AAAA remains publicly open.",
       "Mirror strict Cloudflare-only ingress allowlists in both iptables and ip6tables.", "A05:2021 / CWE-284"),
    _s("CLOUD-05", "Dangling CNAME Subdomain Takeover", "cloud_dns", "common", ("dns", "cloud", "aws", "azure"), "check_subdomain_takeover",
       "Subdomain CNAME points to unclaimed S3, GitHub, Heroku, Azure, Fastly, Vercel, or Netlify.",
       "Remove dangling DNS CNAME records immediately upon decommissioning cloud services.", "A05:2021 / CWE-284"),
    _s("CLOUD-06", "Dangling NS Delegation or Expired SPF Include", "cloud_dns", "uncommon", ("dns", "mail"), "",
       "Subdomain NS record or SPF include/mx delegates trust to an unregistered domain.",
       "Audit NS delegations and SPF include targets routinely for expired domains.", "A05:2021 / CWE-672"),
    _s("CLOUD-07", "Public Cloud Bucket / Unauthenticated Firebase RTDB", "cloud_dns", "uncommon", ("aws", "firebase", "mobile"), "",
       "Misconfigured S3 ACL or Firebase /.json endpoint allows anonymous read/list access.",
       "Block public ACLs and require authenticated Firebase/IAM rules.", "A01:2021 / CWE-284"),
    _s("CLOUD-08", "Cloud Instance Metadata IMDSv1 Exposure via Proxy", "cloud_dns", "rare", ("aws", "cloud", "ssrf"), "",
       "Redirect/SSRF chain reaches cloud link-local metadata when IMDSv2 token is not enforced.",
       "Mandate IMDSv2 session tokens (HttpTokens=required) and block link-local egress.", "A10:2021 / CWE-918"),
    _s("CLOUD-09", "Unprotected Wildcard Staging (*test*) Environment", "cloud_dns", "edge", ("dns", "staging", "mobile"), "enumerate_subdomains_dns",
       "*test*.domain subdomain exposed publicly without VPN/Zero-Trust carrying debug credentials.",
       "Place all dev/staging/test subdomains behind VPN or Cloudflare Access.", "A05:2021 / CWE-284"),

    # ── Injection, SSRF, XXE, XSS/mXSS, Deserialization & Polyglots (24) ─────
    _s("INJ-01", "Unencoded HTML / Attr / Script-Var Reflection", "injection_ssrf", "common", ("web", "html"), "audit_input_reflection",
       "Benign reflection marker appears unescaped in HTML body, attribute, or script block.",
       "Apply context-aware output encoding and strict CSP without unsafe-inline.", "A03:2021 / CWE-79"),
    _s("INJ-02", "DOM Source-to-Sink Taint Pattern", "injection_ssrf", "common", ("javascript", "react", "spa"), "audit_dom_sinks",
       "Inline JS reads location.*/document.URL/window.name into innerHTML/document.write/eval.",
       "Use textContent or vetted sanitizer (DOMPurify) before DOM insertion.", "A03:2021 / CWE-79"),
    _s("INJ-03", "Insecure postMessage Origin / Wildcard Target", "injection_ssrf", "uncommon", ("javascript", "oauth", "spa"), "audit_security_rules",
       "Message listener omits event.origin strict check or sends secrets using targetOrigin '*'.",
       "Verify event.origin strictly with === and specify exact origin in postMessage().", "A01:2021 / CWE-346"),
    _s("INJ-04", "Stored Blind XSS across Support / Backoffice UI", "injection_ssrf", "uncommon", ("web", "support", "mobile"), "",
       "User-supplied profile/ticket/URI data renders unencoded inside internal admin tools.",
       "Apply strict HTML output encoding and CSP inside admin/backoffice panels too.", "A03:2021 / CWE-79"),
    _s("INJ-05", "Mutation XSS (mXSS) in HTML Sanitizer", "injection_ssrf", "rare", ("javascript", "html"), "",
       "Nested <math>/<svg>/<noscript> namespaces mutate when serialized vs reparsed by browser.",
       "Use latest DOMPurify with SAFE_FOR_TEMPLATES and render inside sandboxed iframes.", "A03:2021 / CWE-79"),
    _s("INJ-06", "Client-Side Template Injection & DOM Clobbering", "injection_ssrf", "edge", ("angular", "vue", "javascript"), "",
       "HTML-encoded template retains {{...}} inside framework root, or id attributes clobber globals.",
       "Avoid interpolating untrusted user input inside template blocks; freeze globals.", "A03:2021 / CWE-79"),
    _s("INJ-07", "Database Syntax & Verbose Stack Disclosure", "injection_ssrf", "common", ("php", "mysql", "postgres", "api"), "audit_error_disclosure",
       "Benign quotes/brackets trigger SQL syntax or ORM stack traces in differential response.",
       "Use parameterized prepared statements and suppress verbose errors in production.", "A03:2021 / CWE-89"),
    _s("INJ-08", "Second-Order SQLi & Unparameterized ORDER BY", "injection_ssrf", "uncommon", ("postgres", "mysql", "api"), "",
       "Sort/column/group parameters or previously stored values reach SQL identifiers unvalidated.",
       "Map sort columns and directions via an explicit server-side allowlist dictionary.", "A03:2021 / CWE-89"),
    _s("INJ-09", "NoSQL Operator & Regex Injection", "injection_ssrf", "uncommon", ("mongodb", "node", "api"), "",
       "Unvalidated JSON objects containing $ne/$gt/$regex reach MongoDB query builders.",
       "Coerce query parameters strictly to scalar strings or validate JSON Schema.", "A03:2021 / CWE-943"),
    _s("INJ-10", "Server-Side Template Injection (SSTI)", "injection_ssrf", "uncommon", ("python", "php", "java", "node"), "",
       "User string is compiled directly as template source instead of passed as context value.",
       "Always pass user values strictly as template variables, never template strings.", "A03:2021 / CWE-1336"),
    _s("INJ-11", "ORM Filter DSL Oracle (_startsWith / _contains)", "injection_ssrf", "rare", ("graphql", "node", "prisma"), "",
       "API accepts nested filter objects on secret columns (resetToken_startsWith) enabling oracle.",
       "Disable dynamic relational filters on sensitive or unexposed schema fields.", "A01:2021 / CWE-200"),
    _s("INJ-12", "CRLF Response Splitting & Mail Header Injection", "injection_ssrf", "edge", ("web", "proxy", "smtp"), "",
       "Unfiltered \\r\\n injects extra HTTP headers in Location/Set-Cookie or SMTP headers.",
       "Reject CR/LF control characters across header values, redirect targets, and mail fields.", "A03:2021 / CWE-113"),
    _s("SSRF-01", "Webhook / Avatar Fetcher Missing Private IP Guard", "injection_ssrf", "common", ("api", "webhook", "cloud"), "",
       "Outbound server fetch accepts loopback, RFC 1918, or cloud metadata addresses.",
       "Validate URLs strictly (https only), block private CIDRs, and disable redirects.", "A10:2021 / CWE-918"),
    _s("SSRF-02", "Open Redirect Chained into Server-Side Fetch", "injection_ssrf", "uncommon", ("api", "ssrf", "cloud"), "",
       "Initial host passes allowlist, then HTTP client follows 302 redirect to internal address.",
       "Re-validate resolved IP on every redirect hop or disable auto-redirects completely.", "A10:2021 / CWE-918"),
    _s("SSRF-03", "URL Parser Differential on IPv6 / Octal / Backslash", "injection_ssrf", "uncommon", ("python", "node", "curl"), "",
       "Validator parses different host than HTTP client on userinfo/@/backslash/[::ffff:...].",
       "Use one canonical parser and validate socket-connected peer IP before sending data.", "A10:2021 / CWE-918"),
    _s("SSRF-04", "SVG / HTML-to-PDF Renderer SSRF & Local Read", "injection_ssrf", "rare", ("pdf", "svg", "api"), "",
       "Invoice/report HTML or uploaded SVG causes headless renderer to fetch internal endpoints.",
       "Sanitize HTML/SVG, block network egress from PDF sandbox, and disable local file access.", "A10:2021 / CWE-918"),
    _s("SSRF-05", "DNS Rebinding TOCTOU After Validation", "injection_ssrf", "edge", ("ssrf", "dns", "cloud"), "",
       "Short-TTL domain passes initial DNS check then rebinds to internal IP before connect().",
       "Pin resolved public IP directly into socket connection after validation.", "A10:2021 / CWE-367"),
    _s("INJ-13", "Path Traversal & Prefix Check Bypass", "injection_ssrf", "common", ("api", "files"), "",
       "File download joins user filename without realpath containment with trailing separator.",
       "Resolve canonical realpath and verify strict prefix match against root dir + os.sep.", "A01:2021 / CWE-22"),
    _s("INJ-14", "XML External Entity (XXE) & XInclude in Uploads", "injection_ssrf", "uncommon", ("saml", "soap", "svg", "docx"), "",
       "XML/DOCX/SVG parser resolves external DTDs, entity references, or XInclude directives.",
       "Disable DTDs and external entity resolution on every XML parser instance.", "A05:2021 / CWE-611"),
    _s("INJ-15", "Archive Extraction Zip Slip (../../)", "injection_ssrf", "uncommon", ("api", "files", "mobile"), "",
       "ZIP/TAR unpacker writes archive member paths containing parent traversal outside root.",
       "Canonicalize extracted target paths and reject entries escaping destination root.", "A01:2021 / CWE-22"),
    _s("INJ-16", "Unneutralized CSV Spreadsheet Formula Cells", "injection_ssrf", "uncommon", ("csv", "export", "saas"), "",
       "Exported CSV fields beginning with =,+,-,@ remain unquoted/unprefixed.",
       "Prefix formula-trigger leading characters safely when generating spreadsheet exports.", "A03:2021 / CWE-1236"),
    _s("INJ-17", "Unsafe Deserialization & YAML Constructors", "injection_ssrf", "rare", ("java", "php", "python"), "",
       "Endpoint deserializes untrusted ObjectInputStream, phar:// wrapper, pickle, or unsafe YAML.",
       "Use JSON/safe data formats only; switch YAML to SafeLoader and enforce type allowlists.", "A08:2021 / CWE-502"),
    _s("INJ-18", "Upload Extension vs Inline Serving Confusion", "injection_ssrf", "edge", ("web", "cdn", "storage"), "",
       "SVG/HTML upload validated by MIME header is served inline on same origin with scripts.",
       "Verify magic bytes, strip active content, serve from sandboxed domain with nosniff.", "A04:2021 / CWE-434"),
    _s("INJ-19", "Regex Catastrophic Backtracking (ReDoS)", "injection_ssrf", "edge", ("node", "python", "api"), "",
       "Validation regex with nested quantifiers stalls single-threaded event loop on long input.",
       "Enforce max input length first and avoid ambiguous nested regex quantifiers.", "A05:2021 / CWE-1333"),

    # ── Business Logic, Concurrency, WordPress & Mobile (24) ─────────────────
    _s("BIZ-01", "Concurrent Promo / Coupon Double-Redeem", "business_logic", "common", ("ecommerce", "fintech", "api"), "",
       "Parallel redeem calls bypass single-use check before usage count commits.",
       "Use unique DB constraint on (user_id, promo_id) and transactional row locking.", "A04:2021 / CWE-362"),
    _s("BIZ-02", "Wallet Withdrawal / Transfer Double-Spend Race", "business_logic", "uncommon", ("fintech", "wallet", "postgres"), "",
       "Simultaneous debit calls read identical stale balance before deduction writes.",
       "Use SELECT ... FOR UPDATE, atomic balance >= amount updates, or SERIALIZABLE tx.", "A04:2021 / CWE-362"),
    _s("BIZ-03", "Single-Packet H2 TOCTOU Window in Enrollment", "business_logic", "uncommon", ("http2", "api", "mobile"), "",
       "Lockless read-then-write on quota/renewal endpoints allows counter reversal under concurrency.",
       "Use optimistic @Version column or pessimistic DB locking around state transitions.", "A04:2021 / CWE-362"),
    _s("BIZ-04", "Idempotency-Key Cross-Endpoint / Cross-User Collision", "business_logic", "rare", ("fintech", "api", "redis"), "",
       "Key stored globally without user_id + method + path namespace returns foreign/wrong receipt.",
       "Scope idempotency keys by (tenant_id, endpoint, payload_sha256) with strict TTL.", "A04:2021 / CWE-841"),
    _s("BIZ-05", "Async Callback Failure Rolling Back Completed State", "business_logic", "edge", ("webhook", "fintech", "saml"), "",
       "Late retry of failed callback overwrites already-verified COMPLETED record.",
       "Enforce monotonic terminal state transitions; never overwrite completed results.", "A04:2021 / CWE-841"),
    _s("BIZ-06", "Client-Trusted Price, Fare, Role or DeviceClass", "business_logic", "common", ("ecommerce", "mobile", "mobility"), "",
       "API accepts total/fare/currency/deviceClass directly from client request payload.",
       "Recompute prices, fares, and device classifications strictly on backend.", "A04:2021 / CWE-602"),
    _s("BIZ-07", "Multi-Step Checkout / Issuance Workflow Skip", "business_logic", "common", ("web", "api", "saas"), "",
       "Calling final confirmation endpoint succeeds without completing intermediate verification step.",
       "Persist server-side state machine phase and enforce expected state transition.", "A04:2021 / CWE-841"),
    _s("BIZ-08", "Ride / Booking State & Cross-Participant Abuse", "business_logic", "uncommon", ("mobility", "api", "mobile"), "",
       "Driver/passenger reads, accepts, or cancels unrelated booking ID or jumps state order.",
       "Validate participant assignment and sequential state machine invariants per ride.", "A01:2021 / CWE-639"),
    _s("BIZ-09", "Negative Quantity or Stacked Discount Exceeding 100%", "business_logic", "uncommon", ("ecommerce", "mobility"), "",
       "Negative item count or multiple vouchers reduce invoice total below zero.",
       "Assert strictly positive quantities and clamp discount floor at zero.", "A04:2021 / CWE-840"),
    _s("BIZ-10", "Currency Mismatch & Micro-Unit Rounding Arbitrage", "business_logic", "rare", ("fintech", "ecommerce"), "",
       "Order initiated in low-value currency or fractional units rounds wallet deduction to zero.",
       "Store integer minor currency units consistently and bind order currency to payment.", "A04:2021 / CWE-682"),
    _s("BIZ-11", "Stale Quote vs Altered Route / Geolocation Mismatch", "business_logic", "rare", ("mobility", "mobile"), "",
       "Client locks cheap quote for short coordinates then mutates destination without repricing.",
       "Sign pricing quote with HMAC over (origin, dest, tariff, expires) and verify on dispatch.", "A04:2021 / CWE-840"),
    _s("BIZ-12", "OTP Brute-Force Limit Evasion via Header / Phone Format", "business_logic", "edge", ("auth", "otp", "mobile"), "",
       "OTP rate limit keys on spoofable X-Forwarded-For or unnormalized phone number format.",
       "Bind OTP attempt counter strictly to canonical user/challenge ID with short max attempts.", "A07:2021 / CWE-307"),
    _s("WP-01", "WordPress REST API User Enumeration", "wordpress", "common", ("wordpress", "php"), "audit_exposed_paths",
       "/wp-json/wp/v2/users publicly returns administrator usernames and slugs.",
       "Restrict REST /users endpoint to authenticated administrative roles only.", "A01:2021 / CWE-200"),
    _s("WP-02", "WordPress xmlrpc.php Enabled", "wordpress", "common", ("wordpress", "php"), "audit_exposed_paths",
       "xmlrpc.php responds to GET/POST allowing multicall amplification and pingback SSRF.",
       "Disable xmlrpc.php completely at web server/WAF unless explicitly required.", "A05:2021 / CWE-284"),
    _s("WP-03", "Exposed wp-config Backup, debug.log & Plugin readme", "wordpress", "uncommon", ("wordpress", "php"), "",
       "debug.log, backup config files, or outdated plugin readme.txt (>45d CVEs) accessible.",
       "Disable WP_DEBUG_LOG in production and block .bak/.log/readme files at server layer.", "A05:2021 / CWE-538"),
    _s("WP-04", "Unauthenticated admin-ajax.php Nonce-Free Action", "wordpress", "uncommon", ("wordpress", "php"), "",
       "Custom wp_ajax_nopriv_* action omits check_ajax_referer() or capability authorization.",
       "Enforce nonce verification and current_user_can() checks on all AJAX actions.", "A01:2021 / CWE-862"),
    _s("WP-05", "WordPress oEmbed / Shortcode Proxy SSRF & XSS", "wordpress", "rare", ("wordpress", "php"), "",
       "Exposed /wp-json/oembed/1.0/proxy or shortcode attribute enables unauthenticated SSRF/XSS.",
       "Restrict oEmbed proxy to authenticated authors and escape all shortcode attributes.", "A10:2021 / CWE-918"),
    _s("MOB-01", "Hardcoded Staging URLs / Tokens in Mobile Bundle", "mobile_api", "common", ("android", "ios", "mobile"), "audit_security_rules",
       "APK/IPA strings.xml or JS bundle leaks internal *test* hosts, API keys, or Firebase URLs.",
       "Remove internal staging configs and privileged keys from client mobile binaries.", "A07:2021 / CWE-798"),
    _s("MOB-02", "Exported Android Components Without Permission", "mobile_api", "common", ("android", "mobile"), "",
       "exported=true Activity/Provider/Receiver handles arbitrary Intents or ContentProvider paths.",
       "Set android:exported=false on internal components and sanitize Intent/Content URIs.", "A01:2021 / CWE-926"),
    _s("MOB-03", "Custom URL Scheme Hijack into Privileged WebView", "mobile_api", "uncommon", ("android", "ios", "mobile"), "",
       "Deep link passes attacker URL into WebView carrying @JavascriptInterface or auth headers.",
       "Validate deep-link host strictly against allowlist before opening inside WebView.", "A01:2021 / CWE-939"),
    _s("MOB-04", "WebView shouldOverrideUrlLoading Suffix Match Bug", "mobile_api", "uncommon", ("android", "ios", "mobile"), "",
       "Host check uses endsWith('target.com') or substring match letting eviltarget.com pass.",
       "Parse URL with strict Uri/URL parser and check exact host equality or '.target.com'.", "A01:2021 / CWE-20"),
    _s("MOB-05", "Mutable Implicit PendingIntent Hijack", "mobile_api", "rare", ("android", "mobile"), "",
       "Mutable PendingIntent without explicit component exposes extras to third-party receivers.",
       "Use FLAG_IMMUTABLE and explicit target component on every PendingIntent.", "A01:2021 / CWE-927"),
    _s("MOB-06", "Biometric UI-Only Auth Without Keystore CryptoObject", "mobile_api", "edge", ("android", "ios", "crypto"), "",
       "App relies on BiometricPrompt boolean callback instead of unlocking Keystore CryptoObject.",
       "Bind sensitive tokens/operations directly to biometric-gated Keystore CryptoObject.", "A07:2021 / CWE-287"),
    _s("MOB-07", "Attestation Integrity Check / HMAC Skip", "mobile_api", "edge", ("android", "ios", "kotlin"), "",
       "Backend checks structural presence only or leaves skipKeyAttestation debug toggle enabled.",
       "Verify cryptographic Play Integrity / App Attest signatures and disable bypass flags.", "A02:2021 / CWE-345"),
]


_CATEGORY_LABELS = {
    "auth": "Auth, Sessions, OAuth2/OIDC, SAML, JWT & PKI",
    "api_gateway": "API Gateways, JSON Parsers, GraphQL & WebSockets",
    "cache_smuggling": "Web Cache Poisoning & HTTP Request Smuggling",
    "cloud_dns": "Cloudflare Origin, DNS & Subdomain Takeover",
    "injection_ssrf": "Injection, SSRF, XXE, mXSS & Deserialization",
    "business_logic": "Business Logic, Concurrency & State Machines",
    "wordpress": "WordPress Hardening & Plugin Surface",
    "mobile_api": "Mobile App, Deep-Link & WebView Security",
}


def get_all_scenarios() -> list[dict]:
    """Return a shallow copy of every defensive vulnerability scenario."""
    return [dict(item) for item in SCENARIO_CATALOG]


def get_scenario_stats() -> dict:
    """Return aggregate scenario counts grouped by category, rarity, and auto-check coverage."""
    by_category: dict[str, int] = {}
    by_rarity: dict[str, int] = {}
    auto_covered = 0
    for item in SCENARIO_CATALOG:
        cat = item["category"]
        rar = item["rarity"]
        by_category[cat] = by_category.get(cat, 0) + 1
        by_rarity[rar] = by_rarity.get(rar, 0) + 1
        if item.get("auto_check"):
            auto_covered += 1
    return {
        "total": len(SCENARIO_CATALOG),
        "auto_covered": auto_covered,
        "manual_playbooks": len(SCENARIO_CATALOG) - auto_covered,
        "by_category": by_category,
        "by_rarity": by_rarity,
        "category_labels": dict(_CATEGORY_LABELS),
    }


def search_scenarios(
    query: str = "",
    category: str = "",
    rarity: str = "",
    tech: str = "",
    auto_only: bool = False,
) -> list[dict]:
    """Filter scenarios safely by text query, category, rarity, tech tag, or automation flag."""
    q = (query or "").strip().lower()
    cat = (category or "").strip().lower()
    rar = (rarity or "").strip().lower()
    t = (tech or "").strip().lower()

    results: list[dict] = []
    for item in SCENARIO_CATALOG:
        if cat and item["category"] != cat:
            continue
        if rar and item["rarity"] != rar:
            continue
        if auto_only and not item.get("auto_check"):
            continue
        if t and not any(t in tag.lower() for tag in item.get("tech_tags", [])):
            continue
        if q:
            hay = " ".join(
                [
                    item["id"],
                    item["title"],
                    item["signal"],
                    item["remediation"],
                    item["owasp_cwe"],
                    " ".join(item.get("tech_tags", [])),
                ]
            ).lower()
            if q not in hay:
                continue
        results.append(dict(item))
    return results


_RARITY_WEIGHT = {"edge": 4, "rare": 3, "uncommon": 2, "common": 1}


def suggest_scenarios_for_target(
    tech_stack: Iterable[str] | None = None,
    findings: Iterable[dict] | None = None,
    limit: int = 12,
) -> list[dict]:
    """Rank scenario checks matching detected tech_stack and observed findings."""
    tokens: list[str] = []
    for raw in tech_stack or []:
        low = str(raw or "").strip().lower()
        if low:
            tokens.extend(part for part in low.replace("/", " ").replace("-", " ").split() if len(part) >= 2)
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        for k in ("vuln_type", "title"):
            low = str(f.get(k) or "").strip().lower()
            if low:
                tokens.extend(w for w in low.split() if len(w) >= 3)

    scored: list[tuple[int, dict]] = []
    for item in SCENARIO_CATALOG:
        tags = {t.lower() for t in item.get("tech_tags", [])}
        text_blob = f"{item['title']} {item['signal']} {item['category']}".lower()
        hits = 0
        for tok in set(tokens):
            if tok in tags or any(tok in tg for tg in tags) or tok in text_blob:
                hits += 1
        if hits == 0 and tokens:
            continue
        score = hits * 10 + _RARITY_WEIGHT.get(item["rarity"], 1)
        scored.append((score, dict(item)))

    if not scored:
        scored = [(_RARITY_WEIGHT.get(item["rarity"], 1), dict(item)) for item in SCENARIO_CATALOG]

    scored.sort(key=lambda pair: (-pair[0], pair[1]["id"]))
    safe_limit = max(1, min(int(limit) if not isinstance(limit, bool) else 12, 50))
    return [pair[1] for pair in scored[:safe_limit]]

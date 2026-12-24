# Sources

Generated web fuzzing, payload, and recon lists are declared in `scripts/yaml_lists/lists.yaml`.
The generator normalizes UTF-8/LF output, removes duplicates, and applies per-list filters where a source is known to contain comments, symbols, full URLs, overlong artifacts, or other low-signal entries.

## Recon and Discovery

| Output | Source | Upstream license | Preprocessing |
| --- | --- | --- | --- |
| `dns_subdomains_standard.txt` | SecLists `Discovery/DNS/subdomains-top1million-110000.txt` | MIT | Lowercase, comments removed, DNS-label regex, max 63 chars |
| `http_api_routes_core.txt` | SecLists `Discovery/Web-Content/api/api-endpoints-res.txt` | MIT | Lowercase, comments removed, programming operators and whitespace removed |
| `http_api_routes_realworld.txt` | Assetnote latest `httparchive_apiroutes_*` from `data/automated.json` | Apache-2.0 | Lowercase, comments removed, full URLs, query strings, fragments, and whitespace removed |
| `http_dirs_realworld.txt` | Assetnote latest `httparchive_directories_1m_*` from `data/automated.json` | Apache-2.0 | Lowercase, comments removed, full URLs, query strings, fragments, whitespace, and punctuation-only paths removed |
| `http_headers_hidden.txt` | PortSwigger Param Miner `resources/headers` | Apache-2.0 | Lowercase, comments removed, HTTP-header-name regex |
| `http_params_realworld.txt` | Assetnote latest `httparchive_parameters_top_1m_*` from `data/automated.json` | Apache-2.0 | Lowercase, comments removed, parameter-name regex, placeholders, one-character junk, and URL artifacts removed |
| `usernames_default.txt` | SecLists `Usernames/cirt-default-usernames.txt` | MIT | Lowercase, comments and whitespace removed |
| `bf_directories.txt` | SecLists `raft-large-directories.txt`, SecLists `DirBuster-2007_directory-list-2.3-medium.txt`, dirsearch `db/dicc.txt` | MIT / GPL-2.0-or-later for dirsearch | Exact-line dedupe |

## Payloads

| Output | Source families | Upstream license notes | Preprocessing |
| --- | --- | --- | --- |
| `command_injection.txt` | SecLists and IntruderPayloads | MIT and source-specific project license | Exact-line dedupe plus custom entries |
| `file_inclusion_linux.txt` | SecLists and IntruderPayloads | MIT and source-specific project license | Exact-line dedupe, Windows drive-letter strings excluded |
| `file_inclusion_windows.txt` | SecLists, windowsblindread, PayloadsAllTheThings | MIT and source-specific project licenses | Exact-line dedupe plus custom entries |
| `sqli.txt` | IntruderPayloads, SecLists, PayloadsAllTheThings | Mixed permissive/source-specific project licenses | Exact-line dedupe |
| `ssi_esi.txt` | IntruderPayloads and SecLists | MIT and source-specific project license | Exact-line dedupe plus custom entries |
| `ssti.txt` | PayloadsAllTheThings and SecLists | Mixed permissive/source-specific project licenses | Exact-line dedupe plus custom entries |
| `xss.txt` | IntruderPayloads, SecLists, PayloadsAllTheThings | Mixed permissive/source-specific project licenses | Exact-line dedupe plus custom entries |
| `xss_polyglots.txt` | PayloadsAllTheThings and SecLists | MIT and source-specific project licenses | Exact-line dedupe plus custom entries |
| `xss_portswigger.txt` | SecLists `XSS-Cheat-Sheet-PortSwigger.txt` | MIT | Exact-line dedupe |
| `xxe.txt` | SecLists, PayloadsAllTheThings, IntruderPayloads | Mixed permissive/source-specific project licenses | Exact-line dedupe |
| `crlf.txt`, `dangling_markup.txt`, `redos.txt`, `xslt.txt` | Local `custom_wordlists/` files | Project-local content | Exact-line dedupe |

## Curated Short Lists (non-injection web classes)

Hand-curated, high-signal inputs in `custom_wordlists/` intended for the fast/short tier. Placeholders: `{OAST}` = your out-of-band callback host, `{TARGET}` = the target's own host/domain. Lines are deduplicated and kept NFKC-stable (Unicode bypasses are stored percent-encoded so normalization does not erase them).

| Input | Class | Built from / inspired by | Notes |
| --- | --- | --- | --- |
| `ssrf.txt` | SSRF | HackTricks SSRF + URL-format-bypass pages, PayloadsAllTheThings SSRF, Orange Tsai "A New Era of SSRF", AWS/GCP/Azure/OCI/Alibaba/DO/OpenStack metadata docs | Loopback encodings, IPv6, cloud metadata, parser confusion, alt schemes, rebinding helpers |
| `open_redirect.txt` | Open redirect | HackTricks Open Redirect, PayloadsAllTheThings Open Redirect | Slash/backslash/scheme/whitespace/`@`/encoding bypasses, `javascript:`/`data:` |
| `file_upload_extensions.txt`, `file_upload_content_types.txt`, `file_upload_magic_bytes.txt` | File upload | HackTricks File Upload, PayloadsAllTheThings Upload Insecure Files, file-signature tables | Executable/alt extensions, double/null/trailing-char tricks; MIME spoofing; magic bytes in `\x` escape notation (write them as raw bytes) |
| `http_params_hidden.txt`, `http_headers_hidden_short.txt` | Hidden params / headers | Arjun/Param Miner top hits, HackTricks 403 bypass + special headers | Short top tier; the broad lists stay in `http_params_realworld.txt` / `http_headers_hidden.txt` |
| `http_api_routes_short.txt`, `http_dirs_short.txt` | Content discovery | SecLists, Assetnote, dirsearch, HackTricks per-technology pages | ~500 each: API docs, auth, actuator, debug, VCS, admin, backups, framework/devops/AI-tool panels |
| `sensitive_files.txt` | Sensitive files | HackTricks, SecLists `Discovery/Web-Content` backup/config lists | Env, VCS, cloud creds, IaC state, framework configs, DB dumps, archives, logs |
| `default_credentials.txt` | Default creds | SecLists `Passwords/Default-Credentials`, vendor documentation, Mirai IoT list | `user:pass`, empty password as `user:` |
| `jwt_secrets.txt` | JWT weak secrets | wallarm/jwt-secrets, framework docs/tutorial defaults | Case-sensitive, do not lowercase |
| `cors_origins.txt` | CORS | PortSwigger CORS research, HackTricks CORS bypass | `null`, prefix/suffix/special-char/subdomain/local/scheme origins |
| `host_header_values.txt`, `forwarded_header_values.txt` | Host / X-Forwarded-* spoofing | PortSwigger Host header research, HackTricks | Values only; pair with headers from `http_headers_hidden_short.txt` |
| `prototype_pollution.txt` | Prototype pollution | BlackFan client-side-prototype-pollution, PortSwigger server-side PP research, HackTricks | Query/hash/JSON vectors, safe detection gadgets, known client/server gadgets |
| `http_methods.txt` | HTTP methods | RFC 9110/WebDAV RFC 4918, HackTricks | Verbs plus method-override headers/params |
| `mass_assignment_fields.txt` | Mass assignment | OWASP API Security (API3/API6), HackTricks | Privilege, billing, verification, ownership and tenancy fields |
| `idor_patterns.txt` | IDOR | HackTricks IDOR, PortSwigger access-control labs | ID mutations: neighbours, encodings, arrays/HPP, type juggling, boundaries, UUID/hash/base64 forms |
| `dangling_markup.txt` | Dangling markup | HackTricks Dangling Markup, PortSwigger "Evading CSP with dangling markup" | Original tag-injection probes plus `img`/`meta`/`base`/`form`/`style` exfil payloads |

## Other Generated Files

| Output | Source | Notes |
| --- | --- | --- |
| `trusted_resolvers.txt` | Resolver generation workflow | Generated every 8 hours |
| `ghdb.json` | Google Hacking Database scraper | Generated weekly |

## Source Selection Rules

Prefer primary or well-maintained project sources with clear methodology and licensing. Keep fast/default and broad/thorough tiers separate. Do not merge unrelated use cases into a single mega-list, and avoid adding new payload aggregators unless they provide clearly unique coverage.

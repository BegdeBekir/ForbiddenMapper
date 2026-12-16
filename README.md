<div align="center">

# ForbiddenMapper

**Maps what exists behind a 401/403 with an exists-vs-absent oracle and finds the children and routes where access control is not enforced, without mutating a single request.**

[![build](https://github.com/BegdeBekir/ForbiddenMapper/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/ForbiddenMapper/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/ForbiddenMapper?label=release&color=orange)](https://github.com/BegdeBekir/ForbiddenMapper/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

ForbiddenMapper is an **access-control mapper**, not a bypass tool. It starts where a **401/403** stops you and
**maps the area behind it**, without touching the forbidden request: it learns how the application answers random, definitely-absent paths, so it can tell
**"this path exists but you may not see it"** from **"this path does not exist"**. It then requests a word list of
children under the forbidden path (`/admin/<word>`), shows the ones that exist as a **tree**, and checks whether each
one is **also protected**. A child that serves data while its parent is forbidden (`/admin` → 403 but
`/admin/api/users` → 200) is reported as **access control enforced on the parent but not on a child**. Every request
is an ordinary GET of an ordinary path with your own session: no `..;/`, no encodings, no override headers, no method
or protocol tricks.

## Features

- **Exists-vs-absent oracle**: random sibling paths and the site's public home page form a baseline (status + body similarity + redirect target), so every path is classified **EXISTS-PROTECTED**, **PUBLIC**, **EXISTS**, **NOT-FOUND**, **SOFT-404** or **UNDETERMINED**, with a confidence.
- **Sub-tree discovery behind a 401/403**: a built-in admin/API word list (plus your own words, multi-segment words allowed), optional recursion into discovered directories, each directory with its own baseline.
- **Inconsistent-enforcement finding**: a child that serves content while its parent is protected is re-requested to confirm, then reported (High) with the parent's block, the child, the confirmation and the absent baseline as evidence.
- **Alternate routes**: for each protected child, the API path under the UI path and the UI path under an API prefix (`/admin/settings` → `/api/admin/settings`) are checked for the same gap (Medium, tentative).
- **Precision guards**: catch-all/SPA areas (every path answers the same 200 page) are recognised as **SOFT-404**; areas that answer 403 for any path are **UNDETERMINED** instead of guessed; 200 "access denied" pages count as protected; login pages, static files and health probes are not reported.
- **Tree view** of every mapped area, results table with full evidence, Burp scanner issues, HTML / Markdown report export, results and tree saved in the project.
- **Optional active scan check** (Professional, off by default): when Burp's scanner audits a GET that answers 401/403, the same engine maps one level below it with its own small request budget and returns the confirmed gaps to Burp as scanner issues; each area is mapped once per session.
- **Settings validated as you type**: custom words that will be skipped (dot segments, encodings, `;` parameters, URLs) and an empty word list are shown in red under the settings and repeated on the mapping row; a map stopped by its budget is shown next to the counters; failed requests are counted in the tab and logged.
- **Safe by default**: runs only on an explicit context-menu action (or the opt-in scan check), GET only, in-scope only, request delay and a per-map request budget, Stop button. No request mutation of any kind.

## Compared with similar extensions

ForbiddenMapper maps what exists **behind** a 401/403 and checks that access control is enforced consistently below it. 403 Bypasser, 403 Bypasser+, URL Fuzzer - 401/403 Bypass and the 403 module of Agartha do something else: they take **one** forbidden request and mutate it (`..;/`, `%2e`, case changes, `X-Original-URL`, method swaps, HTTP/1.0) hoping that one variant of the **same** path slips past the block. ForbiddenMapper never mutates a request and never retries the forbidden path in another form. It answers different questions:

- **What exists behind the 403?** An exists-vs-absent oracle built from random sibling paths tells protected-but-present paths from absent ones, and recognises catch-all (soft-404) and blanket-403 areas instead of reporting noise.
- **Is enforcement consistent?** It maps the sub-tree of the forbidden area and reports the children (and alternate API/UI routes) that serve content while their parent is protected, which bypass tools never request because they never leave the original path.
- Generic content-discovery tools (Burp's own discovery, directory brute-forcers) report status codes; they do not compare against an absent baseline per directory, and they do not relate a child's protection to its parent's.

## How it works

1. **Baseline**: ForbiddenMapper requests three random, non-existent siblings in each directory it probes, plus the site root (a known public page).
2. **Base**: the forbidden path is classified against its parent's baseline (e.g. `/admin` answers 403 where random siblings answer 404 → **EXISTS-PROTECTED**).
3. **Children**: each word is requested under the base and classified against the baseline of its own directory.
4. **Consistency**: a **PUBLIC** child below a protected parent is requested again; if it still serves the same content, the gap is reported. Protected children are also checked on their alternate routes.

| Classification | Meaning |
|---|---|
| **EXISTS-PROTECTED** | Answers differently from absent paths and refuses access (401/403, redirect to login, or a 200 access-denied page). |
| **PUBLIC** | Exists and serves content. Under a protected parent this is the finding (unless it is a login page, static file or health probe). |
| **EXISTS** | Exists, but the answer is neither content nor a refusal (405, 500, directory redirect). |
| **NOT-FOUND** | Answers exactly like random absent paths that return 404. |
| **SOFT-404** | Answers like random absent paths that return 200 (catch-all route / SPA shell), or with the home page. Not reported as existing. |
| **UNDETERMINED** | The area answers every path the same way (e.g. 403 for anything): existence cannot be told, so none is claimed. |

## Installation

### Prebuilt JAR (recommended)

1. Download **`ForbiddenMapper.jar`** from the [latest release](https://github.com/BegdeBekir/ForbiddenMapper/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **ForbiddenMapper** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Browse the application through Burp until you meet a **401/403** you would like to look behind (e.g. `GET /admin`), using the session you want to test with (its cookies are reused).
2. Right-click the request → **ForbiddenMapper: map the area behind this path**.
3. Watch the **tree** on the left fill with the paths that exist. Red rows are confirmed enforcement gaps; yellow rows are protected children; open a row to see the probe, the confirmation, the protected parent and the absent siblings.
4. To check one path only, right-click it → **ForbiddenMapper: classify this path (exists / absent)**.
5. Add your own words (or **Load word file…**) for application-specific names, raise **Levels to map** to recurse into discovered directories, and set a delay / budget for production targets.
6. Optional (Professional): tick **Also map 401/403 responses during active scans**; Burp's scanner then maps one level below every 401/403 GET it audits, within the scan budget, and lists the gaps with the other scanner issues.

## Settings

- **Custom words** — extra children to look for, one per line; multi-segment words such as `api/v3/users` are allowed; lines with `..` / `.` segments, `;`, `%`-encodings, queries or URLs are skipped and listed in red under the settings.
- **Use the built-in admin/API list** — about 130 common admin, API and framework paths.
- **List only paths that exist** — hide NOT-FOUND / SOFT-404 / UNDETERMINED rows (they are still counted).
- **Check alternate routes of protected children** — the API-under-UI and UI-under-API routes of each protected child.
- **Report confirmed gaps as Burp issues**, **Only in-scope targets**.
- **Delay between requests (ms)**, **Request budget per map** (default 800), **Levels to map below the base** (1–3).
- **Also map 401/403 responses during active scans** (off by default) and **Request budget per area in active scans** (default 200, 30–1000; one level, each area once per session).

Scanner issues and the active scan check need Burp Suite Professional; mapping, the tree, the table and report export work in Community.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

- Access control enforced on the parent but not on a child (High) — a confirmed child that serves content while its parent answers 401/403.
- Access control inconsistent across alternate routes (Medium, tentative) — an alternate route (e.g. `/api/admin/settings`) serves content while the route it mirrors (`/admin/settings`) is protected.

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| ForbiddenMapper tab and context-menu actions | ✅ | ✅ |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/ForbiddenMapper.jar`.

```bash
git clone https://github.com/BegdeBekir/ForbiddenMapper.git
cd ForbiddenMapper
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/ForbiddenMapper.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.forbiddenmapper` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/ForbiddenMapper/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/forbiddenmapper/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| **ForbiddenMapper** (this one) | Map what exists behind a 401/403 and find children where access control is missing |
| [InputTrail](https://github.com/BegdeBekir/InputTrail) | Second-order sink mapper: where stored input resurfaces, for stored XSS and CSV injection |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Mass assignment proven by read-back; data exposure judged against the app's client code |
| [ResetPoison](https://github.com/BegdeBekir/ResetPoison) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit the stored upload: who can read it, guessable names, serving headers, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde

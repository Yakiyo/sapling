# Project Plan: Self-Contained SQL Injection Learning Platform (SEED Labs Compatible)

> [!IMPORTANT]
> **Status:** All sprints (1–11 and 8b) are implemented. The first GitHub Actions run, which tests the macOS and Linux ARM downloads, and the first release are still to come.

### Companion Planning Artifacts
- **[COMPATIBILITY_SPEC.md](./COMPATIBILITY_SPEC.md):** Drop-in SEED Labs 20.04 schema, baseline fixtures, HTTP route/parameter compatibility, and MySQL-vs-SQLite technical investigation.
- **[ACCEPTANCE_TESTS.md](./ACCEPTANCE_TESTS.md):** Formal acceptance-test specifications for all 7 original SEED tasks (`AT-1`–`AT-3.3`), Secure Mode regressions (`SR-2.1`–`SR-3.3`), automated test architecture, and distribution criteria.
- **[TEST_MATRIX.md](./TEST_MATRIX.md):** Requirements-to-tests traceability matrix, SEED-task-to-sprint mapping, and Windows 11 / Linux / macOS release verification matrix.

---

## 1. Project Overview and Scope

### Vision
Build a lightweight, self-contained educational web application that serves as a **practical drop-in replacement** for the **SEED Labs 20.04 SQL Injection Attack Lab** (`Web_SQL_Injection`), while also providing a modern side-by-side **Secure Mode** and live **SQL Query Inspector**.

A student can download a single OS-native binary (Windows 11, Linux, or macOS)—without installing Go, Docker, WSL, Apache, PHP, or MySQL—launch it locally, and complete all seven original SEED attack exercises verbatim, plus the Task 4 countermeasure as an in-browser exercise.

### In Scope
- **SEED Labs Drop-In Compatibility:** Preserves the `credential` table, employee names/fixtures (`Admin`, `Alice`, `Boby`, `Ryan`, `Samy`, `Ted`), `GET /unsafe_home.php` login & `curl` workflow, `/unsafe_edit_backend.php` profile editing, exact form parameter names (`username`, `Password`, `NickName`, `Email`, `Address`, `PhoneNumber`), MySQL `#` comments, `SHA1()`, and single-statement execution restriction (Task 2.3).
- **Built-In SQL Console (`sapling sql` CLI & `/sql` Web UI):** Allows completing Task 1 (`SELECT * FROM credential WHERE Name='Alice';`) without installing `mysql` or `sqlite3`.
- **Task 4 Countermeasure Exercise (`/exercises/prepared-statement`):** Students rewrite the vulnerable login query with `?` placeholders and Sapling checks it against real logins and attacks. It replaces editing `defense/unsafe.php`, which a compiled binary cannot offer.
- **Dual-Mode Comparison (`/vuln/*` & SEED aliases vs. `/secure/*`):** Equivalent functionality implemented in isolated vulnerable and secure packages so students can test identical payloads against both.
- **SQL Query Inspector & Learning Portal:** Live inspection of intended vs. executed SQL, collapsible hints, and side-by-side vulnerable/secure explanations mapped to all 7 SEED tasks.
- **Automated Database Lifecycle:** Auto-creates and seeds SQLite on first run, with idempotent `seed` and repeatable `reset` via CLI and web UI.
- **Zero-Install Release Binaries:** Cross-compiled `CGO_ENABLED=0` binaries verified on Windows 11, Linux, and macOS.

### Out of Scope
- Public internet deployment, multi-tenant hosting, or non-SQLi vulnerability classes (XSS, CSRF, SSRF, RCE).
- Frontend build toolchains (Node.js, npm, React, Tailwind CLI) or external database servers.

---

## 2. Functional and Non-Functional Requirements

### Functional Requirements
| ID | Category | Requirement |
|---|---|---|
| **FR-1** | SEED Drop-In App | Preserve SEED login (`GET /unsafe_home.php`), Admin all-records view, employee self-view, profile editing (`/unsafe_edit_frontend.php`, `/unsafe_edit_backend.php`), and exact parameter names. |
| **FR-2** | 7 Original Tasks | Faithfully reproduce all 7 SEED tasks: Task 1 (SQL query), Task 2.1 (Web Admin bypass), Task 2.2 (`curl` GET bypass), Task 2.3 (stacked query rejection), Task 3.1 (Alice salary), Task 3.2 (Boby salary = 1), Task 3.3 (Boby password takeover & login). |
| **FR-2b** | SEED Task 4 | Let students fix the vulnerable login query themselves with a prepared statement and verify the fix (`/exercises/prepared-statement`). |
| **FR-3** | Secure Counterpart | Implement equivalent hardened features under `/secure/*` using parameterized queries, `bcrypt`, input validation, ownership/RBAC checks, and safe error handling. |
| **FR-4** | Query Inspector | Display intended SQL template, executed SQL (including `#` rewrite notices in Vuln Mode or `?` placeholders + redacted params in Secure Mode), row counts, and diagnostic errors. |
| **FR-5** | Learning Portal | Provide exercise guides mapped 1-to-1 to SEED tasks with objectives, collapsible hints, and vulnerable-vs-secure code diffs. |
| **FR-6** | DB Lifecycle | Auto-seed on first run; provide idempotent `seed` and repeatable `reset` via CLI (`sapling seed`, `sapling reset`) and Web UI (`POST /lab/reset`). |

### Non-Functional Requirements
| ID | Category | Requirement |
|---|---|---|
| **NFR-1** | Zero-Infra Distribution | Single `CGO_ENABLED=0` binary per OS (Windows 11, Linux, macOS) with embedded templates/assets/SQL—runs without Go or any DB server installed. |
| **NFR-2** | Safety & Isolation | Bind strictly to `127.0.0.1` by default; isolate `internal/vuln` from `internal/secure`; use only fictional data. |
| **NFR-3** | Fidelity | Do not silently alter original SEED exercise behavior; bridge MySQL-vs-SQLite differences explicitly via a tested compatibility layer. |
| **NFR-4** | Reliability | Configure SQLite WAL mode + busy timeout; recover cleanly from destructive experiments via transactional reset. |
| **NFR-5** | Testability | Automated unit, integration, 7-task acceptance, differential regression, and compiled-binary E2E tests running strictly on local disposable databases. |

---

## 3. Recommended Technology Stack and Justification

| Layer | Choice | Justification & Trade-offs |
|---|---|---|
| **Language** | **Go 1.23+** | Native cross-compilation (`CGO_ENABLED=0`) for Windows 11, Linux, and macOS; enhanced `http.ServeMux` removes router dependencies. |
| **HTTP Server** | `net/http` (stdlib) | Zero external dependencies; native `r.URL.Query()` matches PHP `$_GET` URL-decoding for Task 2.2 `curl` requests. |
| **Database** | **SQLite 3.49.1** via **`modernc.org/sqlite v1.37.0`** (Pinned) | Pure-Go SQLite driver (zero CGO) pinned to a single stable version in `go.mod` to avoid upstream drift. Supports `RegisterDeterministicScalarFunction` for `SHA1()`. |
| **Compatibility Target** | **MySQL 8.0 (LTS)** (SEED Labs 20.04) | Fixed behavioral target (`internal/db/mysqlcompat.go`, ~120 lines): quote-aware `#` -> `--` comment translation, `SHA1()` registration, `COLLATE NOCASE`, and multi-statement rejection (Task 2.3). Frozen to MySQL 8.0 + SQLite 3.49.1 only. |
| **Password Hashing** | `crypto/sha1` (Vuln) + `golang.org/x/crypto/bcrypt` (Secure) | `Password` stores SHA-1 hex for exact SEED Task 2/3.3 compatibility; `PasswordBcrypt` stores salted `bcrypt` for Secure Mode. |
| **Templating & UI** | `html/template`, CSS3, Vanilla JS, `embed` | Automatic HTML escaping prevents accidental XSS; `//go:embed` bundles everything into the release binary. |

---

## 4. Architecture and Component Descriptions

### Overall System Architecture

```mermaid
flowchart TD
    Client["Student Browser / curl / CLI"] --> Router["HTTP Router & Middleware (net/http)"]
    Router --> Portal["Learning Portal, /sql Console & /lab/reset"]
    Router --> VulnH["Vulnerable & SEED Alias Handlers (/unsafe_*.php, /vuln/*)"]
    Router --> SecH["Secure Handlers (/secure/*)"]

    VulnH --> Session["Session Manager (Mode-Scoped Cookies)"]
    SecH --> Session

    VulnH --> VulnRepo["internal/vuln (Concatenated SQL)"]
    VulnRepo --> Compat["internal/db/mysqlcompat (# rewrite + stacked-query guard)"]
    SecH --> SecRepo["internal/secure (Parameterized SQL + bcrypt)"]

    Compat --> DB["SQLite (modernc.org/sqlite + SHA1() UDF)"]
    SecRepo --> DB
    Portal --> Seeder["DB Initializer & Seeder"]
    Seeder --> DB

    VulnRepo --> Trace["QueryTrace Capture"]
    SecRepo --> Trace
    Trace --> Templates["html/template Renderer + Query Inspector"]
```

### Key Architectural Decisions
1. **SEED Drop-In Route Aliasing + Explicit Mode Separation:** Mount exact SEED endpoints (`/index.html`, `/unsafe_home.php`, `/unsafe_edit_frontend.php`, `/unsafe_edit_backend.php`) alongside `/vuln/*` (sharing vulnerable handlers) and hardened `/secure/*` (isolated secure handlers).
2. **MySQL-to-SQLite Compatibility Layer (`internal/db/mysqlcompat.go`):** Detailed in [COMPATIBILITY_SPEC.md](./COMPATIBILITY_SPEC.md#L82-L106). Handles:
   - Quote-aware `#` -> `--` line comment translation (Vuln Mode & `/sql` console only).
   - Registered deterministic `SHA1()` SQLite scalar function.
   - `COLLATE NOCASE` on `Name` and `EID`.
   - Quote- and comment-aware multi-statement detector rejecting stacked `;` queries to faithfully reproduce PHP `mysqli::query()`'s Task 2.3 restriction.
3. **Mode-Isolated Sessions:** Separate cookies (`sapling_vuln_sid` vs. `sapling_secure_sid`) prevent a Vulnerable Mode login bypass from authenticating into Secure Mode.
4. **Zero-Config Default Command:** Running the compiled binary with no arguments (e.g., double-clicking `sapling.exe` on Windows 11) defaults to `serve` with automatic DB initialization and seeding.

---

## 5. Database Schema Proposal

See [COMPATIBILITY_SPEC.md](./COMPATIBILITY_SPEC.md#L13-L47) for the complete column specification and 6 baseline SEED fixtures (`Admin`, `Alice`, `Boby`, `Ryan`, `Samy`, `Ted`).

```mermaid
erDiagram
    credential {
        INTEGER ID PK
        TEXT Name UK "COLLATE NOCASE (Admin, Alice, Boby...)"
        TEXT EID UK "COLLATE NOCASE (10000...)"
        INTEGER Salary "Annual salary"
        TEXT birth "Birth date"
        TEXT ssn "Fictional SSN"
        TEXT PhoneNumber "Fictional phone"
        TEXT Address "Fictional address"
        TEXT Email "Fictional email"
        TEXT nickname "Display nickname"
        TEXT Password "40-char SHA-1 hex (Vuln / SEED mode)"
        TEXT PasswordBcrypt "bcrypt hash (Secure mode only)"
    }

    lab_meta {
        TEXT key PK
        TEXT value
    }
```

---

## 6. Proposed API Routes and Application Flows

| Method & Path | Alias / Mode | Purpose |
|---|---|---|
| `GET /` | Portal | Landing page: lab status, links to SEED App, Secure App, SQL Console, and Exercises. |
| `GET /health` | System | JSON health check (`status`, `db_ok`, `employee_count`, `vuln_enabled`); 503 `degraded` when the table is missing. |
| `GET /sql` / `POST /sql` | Lab Tool | Built-in Web SQL Console (CSRF-protected, disabled by `--secure-only`) for **Task 1** (supports `SHOW TABLES`, `DESCRIBE credential`, `SELECT ...`). |
| `GET /exercises`, `GET /exercises/{slug}` | Learning | Exercise catalog & detailed guides mapped to SEED Tasks 1, 2.1–2.3, 3.1–3.3, 4, and Query Logic. Readable under `--secure-only`, without links to the disabled pages. |
| `GET` / `POST /exercises/prepared-statement` | Learning | **Task 4:** fix-the-query exercise, checked against a throwaway in-memory database (CSRF-protected, disabled by `--secure-only`). |
| `POST /lab/reset` | Lab Control | Transactional DB reset restoring all 6 baseline SEED fixtures + clearing sessions. |
| `GET /index.html`, `GET /vuln/login` | Vulnerable | Login page (`username`, `Password`). |
| `GET /unsafe_home.php`, `GET /vuln/home` | Vulnerable | **Tasks 2.1, 2.2, 2.3:** Vulnerable `SELECT` login; displays all records for `Admin`, own record for others. |
| `GET /unsafe_edit_frontend.php`, `GET /vuln/profile/edit` | Vulnerable | Profile edit form (`NickName`, `Email`, `Address`, `PhoneNumber`, `Password`). |
| `GET` / `POST /unsafe_edit_backend.php`, `POST /vuln/profile/edit` | Vulnerable | **Tasks 3.1, 3.2, 3.3:** Vulnerable `UPDATE credential SET ... WHERE ID=<session_id>`. |
| `GET /logoff.php` (SEED name), `GET /logout.php`, `POST /vuln/logout` | Vulnerable | Clears `sapling_vuln_sid`. |
| `GET` / `POST /secure/login`, `POST /secure/logout` | Secure | Parameterized lookup + `bcrypt` verification + generic error message. |
| `GET /secure/home` | Secure | Authenticated dashboard (Admin sees directory/records; regular users see own record only). |
| `GET` / `POST /secure/profile/edit` | Secure | Parameterized `UPDATE` on allowlisted fields bound to `session.ID` + validation. |
| `POST /secure/profile/password` | Secure | Dedicated password update verifying current `bcrypt` hash + session rotation. |

---

## 7. Proposed Directory Structure

```text
sapling/
├── go.mod
├── go.sum
├── main.go                       # CLI: serve (default), seed, reset, sql, version
├── README.md                     # Zero-install binary quickstart & SEED lab guide
├── .gitignore
├── internal/
│   ├── config/
│   │   └── config.go             # Flags, env vars, loopback guard
│   ├── model/
│   │   ├── credential.go         # Credential domain struct & validators
│   │   ├── trace.go              # QueryTrace struct for SQL Inspector
│   │   └── exercise.go           # Exercise metadata structs
│   ├── db/
│   │   ├── db.go                 # SQLite open, WAL/pragmas, SHA1() UDF, schema init
│   │   ├── mysqlcompat.go        # Quote-aware # -> -- rewriter, stacked-query blocker, SHOW/DESCRIBE
│   │   ├── schema.sql            # Embedded credential & lab_meta DDL
│   │   └── seed.go               # Canonical 6 SEED fixtures, idempotent Seed() & Reset()
│   ├── auth/
│   │   ├── session.go            # In-memory session store, mode-scoped cookies
│   │   └── csrf.go               # CSRF helper (applied to /secure/* and /lab/reset)
│   ├── vuln/
│   │   ├── auth.go               # Tasks 2.1, 2.2, 2.3: Vulnerable login SELECT
│   │   ├── employee.go           # Admin all-records / self-record retrieval
│   │   └── profile.go            # Tasks 3.1, 3.2, 3.3: Vulnerable profile UPDATE
│   ├── secure/
│   │   ├── auth.go               # Parameterized login + bcrypt verification
│   │   ├── employee.go           # Authorized record retrieval
│   │   └── profile.go            # Validated, allowlisted UPDATE + password change
│   ├── exercises/
│   │   └── catalog.go            # Guides for all 7 SEED tasks + Query Logic lab
│   ├── web/
│   │   ├── server.go             # Router (SEED aliases + /vuln/* + /secure/* + /sql)
│   │   ├── handlers_portal.go    # Home, /health, /sql, /exercises, /lab/reset
│   │   ├── handlers_vuln.go      # /unsafe_*.php & /vuln/* handlers
│   │   └── handlers_secure.go    # /secure/* handlers
│   └── acceptance/
│       ├── seed_tasks_test.go    # Formal AT-1 through AT-3.3 automated suite
│       └── regression_test.go    # Vuln vs. Secure differential test matrix
├── tests/
│   └── binary_e2e_test.go        # Build-tagged (e2e) black-box test against compiled binary
└── web/                          # Embedded via //go:embed
    ├── templates/
    │   ├── layout.html
    │   ├── partials/inspector.html
    │   ├── home.html
    │   ├── sql_console.html
    │   ├── exercises_list.html
    │   ├── exercise_detail.html
    │   ├── login.html
    │   ├── home_dashboard.html
    │   └── profile_edit.html
    └── static/
        ├── css/style.css
        └── js/app.js
```

---

## 8. Vulnerable and Secure Implementation Strategy

- **Strict Package Boundary:** All intentionally vulnerable SQL string concatenation resides solely inside `internal/vuln`. Every file carries the header `// INTENTIONALLY VULNERABLE CODE — FOR LOCAL EDUCATIONAL USE ONLY.`
- **Compatibility Layer Scope:** `mysqlcompat.RewriteComments` and `mysqlcompat.RejectStackedStatements` are invoked **only** by `internal/vuln` and the `/sql` console—never by `internal/secure`.
- **Network Safety:** Defaults to `127.0.0.1:8080`; refuses non-loopback hosts unless `--allow-non-localhost` is explicitly passed; `--secure-only` disables all `/unsafe_*.php` and `/vuln/*` routes and the `/sql` console.

---

## 9. Detailed Sprint-by-Sprint Development Roadmap (11 Sprints)

See [TEST_MATRIX.md](./TEST_MATRIX.md#L19-L33) for the complete SEED-Task-to-Sprint mapping table.

```mermaid
flowchart LR
    S1["S1: Foundation & CLI"] --> S2["S2: SQLite, Compat Layer & SEED Fixtures"]
    S2 --> S3["S3: Models & Web Shell"]
    S3 --> S4["S4: Sessions & Auth"]
    S4 --> S5["S5: Secure App"]
    S5 --> S6["S6: Vuln Login, SEED GET & SQL Console (Tasks 1, 2.1-2.3)"]
    S6 --> S7["S7: Vuln Edit UPDATE & Reset (Tasks 3.1-3.3)"]
    S7 --> S8["S8: Query Inspector & Logic Lab"]
    S8 --> S8b["S8b: Prepared Statement Exercise (Task 4)"]
    S8b --> S9["S9: Learning Portal & SEED Guides"]
    S9 --> S10["S10: Formal Acceptance & Regression Suite"]
    S10 --> S11["S11: Cross-Platform Binary Packaging & E2E"]
```

---

### Sprint 1: Project Foundation, CLI Entrypoint & Configuration
- **Objective:** Establish Go 1.23+ module, CLI subcommands (`serve` [default], `seed`, `reset`, `sql`, `version`), config loader, loopback safety guard, and graceful shutdown.
- **Tasks:** Create `go.mod`, `.gitignore`, `internal/config/config.go` (default `127.0.0.1:8080`, `--port 0` support for tests, `--secure-only`, `--allow-non-localhost`), `main.go`, `/health` endpoint.
- **Files:** `go.mod`, `.gitignore`, `main.go`, `internal/config/config.go`, `internal/config/config_test.go`.
- **Dependencies:** None.
- **Deliverables:** Runnable CLI refusing unsafe bind addresses and serving `/health`.
- **Acceptance Criteria:** Default bind is `127.0.0.1:8080`; `--host 0.0.0.0` exits non-zero; `Ctrl+C` shuts down cleanly.
- **Testing:** Unit tests for config flags & loopback guard (`127.0.0.1`, `localhost`, `::1`, `0.0.0.0`).
- **Challenges:** Ensuring no-arg invocation defaults cleanly to `serve` for Windows double-click usability.

### Sprint 2: SQLite Integration, MySQL Compatibility Layer & SEED Fixtures
- **Objective:** Integrate `modernc.org/sqlite`, create the `credential` schema with `COLLATE NOCASE`, register `SHA1()`, implement `mysqlcompat.go`, and seed the 6 canonical SEED fixtures.
- **Tasks:**
  - Add `modernc.org/sqlite` and `golang.org/x/crypto/bcrypt`.
  - Author embedded `internal/db/schema.sql` (`credential` + `lab_meta`).
  - Register deterministic `SHA1(text)` scalar UDF in `internal/db/db.go`.
  - Implement `internal/db/mysqlcompat.go`: quote-aware `#` -> `--` rewriter, stacked-statement detector/blocker, and `SHOW TABLES` / `DESCRIBE` translator for Task 1.
  - Implement idempotent `Seed()` and transactional `Reset()` with `Admin`, `Alice`, `Boby`, `Ryan`, `Samy`, `Ted` (computing both SHA-1 `Password` and `bcrypt` `PasswordBcrypt`).
- **Files:** `internal/db/schema.sql`, `internal/db/db.go`, `internal/db/mysqlcompat.go`, `internal/db/seed.go`, `internal/db/db_test.go`, `internal/db/mysqlcompat_test.go`, `main.go`.
- **Dependencies:** Sprint 1.
- **Deliverables:** Pure-Go SQLite layer with full MySQL compatibility helpers and verified SEED fixtures.
- **Acceptance Criteria:** `SELECT SHA1('seedalice')` matches Go `sha1.Sum`; `#` outside quotes rewrites to `--` while `'Apt #4'` stays intact; `SELECT 1; UPDATE ...` is rejected by `RejectStackedStatements`; `seed` is idempotent and `reset` restores all 6 rows.
- **Testing:** Comprehensive unit tests for `mysqlcompat` edge cases (escaped quotes `''`, `#` inside strings, trailing `;` vs stacked `;`), `SHA1()`, `Seed()`, and `Reset()`.
- **Challenges:** Handling escaped single quotes (`''`) accurately in the SQL lexer when scanning for `#` and `;`.

### Sprint 3: Domain Models, Query Tracing & Base Web Shell
- **Objective:** Define `Credential` and `QueryTrace` structs, embedded `html/template` renderer, base CSS/JS, and landing page.
- **Tasks:** Create `internal/model/credential.go`, `internal/model/trace.go`, `web/templates/layout.html`, `web/templates/home.html`, `web/static/css/style.css`, `web/static/js/app.js`, `internal/web/server.go`, `internal/web/handlers_portal.go`.
- **Files:** `internal/model/*`, `internal/web/server.go`, `internal/web/handlers_portal.go`, `web/templates/layout.html`, `web/templates/home.html`, `web/static/*`.
- **Dependencies:** Sprint 2.
- **Deliverables:** Styled embedded web shell with Portal, Vulnerable, and Secure mode banners.
- **Acceptance Criteria:** `GET /` and `/static/*` return `200 OK`; `html/template` auto-escapes untrusted strings.
- **Testing:** `httptest` rendering tests and model validation unit tests.
- **Challenges:** Parsing `layout.html` per page template cleanly to avoid block collisions.

### Sprint 4: Session Management, Mode-Scoped Cookies & CSRF Protection
- **Objective:** Implement thread-safe in-memory sessions with separate cookies per mode and CSRF protection for Secure Mode and `/lab/reset`.
- **Tasks:** Implement `internal/auth/session.go` (`sapling_vuln_sid`, `sapling_secure_sid`, `HttpOnly`, `SameSite=Lax`, TTL, `Rotate`) and `internal/auth/csrf.go`.
- **Files:** `internal/auth/session.go`, `internal/auth/csrf.go`, `internal/auth/session_test.go`.
- **Dependencies:** Sprint 3.
- **Deliverables:** Mode-isolated session middleware and CSRF token helper.
- **Acceptance Criteria:** A `vuln` cookie cannot access `/secure/*`; logout invalidates server-side session; passes `go test -race`.
- **Testing:** Concurrency, expiration, rotation, and cross-mode isolation unit tests.
- **Challenges:** Keeping `/unsafe_home.php` and `/unsafe_edit_backend.php` compatible with `curl` / SEED GET requests (no CSRF token required on `/unsafe_*.php`, while enforced on `/secure/*` and `/lab/reset`).

### Sprint 5: Secure Employee Application (`/secure/*`)
- **Objective:** Build the hardened reference implementation of the Employee App (`SR-2.1`–`SR-3.3` baseline).
- **Tasks:** Implement `internal/secure/auth.go` (parameterized lookup + `bcrypt`), `internal/secure/employee.go` (RBAC: Admin sees all, others see own record), `internal/secure/profile.go` (allowlisted `UPDATE` bound to `session.ID` + dedicated password change with session rotation), `internal/web/handlers_secure.go`, and shared templates (`login.html`, `home_dashboard.html`, `profile_edit.html`).
- **Files:** `internal/secure/*`, `internal/web/handlers_secure.go`, `web/templates/login.html`, `web/templates/home_dashboard.html`, `web/templates/profile_edit.html`.
- **Dependencies:** Sprint 4.
- **Deliverables:** Complete Secure Mode application resisting all SEED SQLi payloads.
- **Acceptance Criteria:** Valid users log in, view authorized records, edit allowed fields, and change passwords; SQLi strings are treated as literal data and never alter salaries or other users.
- **Testing:** Unit + HTTP tests verifying normal flows and `SR-2.1`–`SR-3.3` defenses.
- **Challenges:** Ensuring Secure Mode returns constant generic login errors and never leaks SQLite error details.

### Sprint 6: Vulnerable Auth, SEED GET Routes & SQL Console (Tasks 1, 2.1, 2.2, 2.3)
- **Objective:** Implement the built-in SQL Console (Task 1) and vulnerable login/dashboard routes matching SEED Labs verbatim (Tasks 2.1, 2.2, 2.3).
- **Tasks:**
  - Implement `sapling sql` CLI subcommand and `GET/POST /sql` web console (supporting `SHOW TABLES`, `DESCRIBE credential`, and `SELECT * FROM credential WHERE Name='Alice';`).
  - Implement `internal/vuln/auth.go` and `internal/vuln/employee.go` routing through `mysqlcompat.RejectStackedStatements` and `mysqlcompat.RewriteComments`.
  - Wire `/index.html`, `/unsafe_home.php` (`GET` with `username`, `Password`), `/logout.php`, and `/vuln/*` aliases in `internal/web/handlers_vuln.go`.
  - When authenticated as `Admin` (case-insensitive), display all 6 employee records; otherwise display only the logged-in user's record.
  - Respect `--secure-only` (omit all `/unsafe_*.php` and `/vuln/*` routes).
- **Files:** `internal/vuln/auth.go`, `internal/vuln/employee.go`, `internal/web/handlers_vuln.go`, `web/templates/sql_console.html`, `main.go`.
- **Dependencies:** Sprint 5.
- **Deliverables:** Fully working Tasks 1, 2.1, 2.2, and 2.3.
- **Acceptance Criteria:** `AT-1`, `AT-2.1`, `AT-2.2`, and `AT-2.3` pass; `curl 'http://127.0.0.1:8080/unsafe_home.php?username=Admin%27%23&Password='` returns all 6 employees; stacked query returns error and leaves DB untouched.
- **Testing:** Automated HTTP + CLI tests for `AT-1` through `AT-2.3`.
- **Challenges:** Scanning `SELECT` columns with `sql.NullString` / flexible scanning so experimental student `UNION` queries don't panic Go's scanner.

### Sprint 7: Vulnerable Profile Edit (`UPDATE` SQLi) & In-App Reset (Tasks 3.1, 3.2, 3.3)
- **Objective:** Implement vulnerable profile editing (`unsafe_edit_frontend.php`, `unsafe_edit_backend.php`, `/vuln/profile/edit`) and one-click `POST /lab/reset`.
- **Tasks:**
  - Implement `internal/vuln/profile.go` executing concatenated `UPDATE credential SET nickname='...', email='...', address='...', [Password='...',] PhoneNumber='...' WHERE ID=<session_id>` through `mysqlcompat`.
  - Wire `GET /unsafe_edit_frontend.php`, `GET/POST /unsafe_edit_backend.php` (accepting exact parameters `NickName`, `Email`, `Address`, `PhoneNumber`, `Password`), and `/vuln/profile/edit`.
  - Wire `POST /lab/reset` (with navbar button + confirmation) that runs transactional `db.Reset()` and clears all active sessions.
- **Files:** `internal/vuln/profile.go`, `internal/web/handlers_vuln.go`, `internal/web/handlers_portal.go`, `web/templates/layout.html`.
- **Dependencies:** Sprint 6.
- **Deliverables:** Fully working Tasks 3.1, 3.2, 3.3, and one-click DB reset.
- **Acceptance Criteria:** `AT-3.1` (Alice salary), `AT-3.2` (Boby salary = 1), and `AT-3.3` (Boby password change via `SHA1('...')` and hex hash + subsequent login as Boby) all pass; `POST /lab/reset` restores baseline fixtures.
- **Testing:** Automated tests executing `AT-3.1`–`AT-3.3` and verifying reset recovery.
- **Challenges:** Ensuring `GET` and `POST` both work on `/unsafe_edit_backend.php` while preserving `session.ID` from the cookie.

### Sprint 8: SQL Query Inspector & Interactive Logic Lab
- **Objective:** Surface live SQL execution details on every page and provide an interactive side-by-side comparison of string concatenation vs. parameterized queries.
- **Tasks:**
  - Create `web/templates/partials/inspector.html` showing Mode, Intended SQL, Executed SQL (plus `#` -> `--` compatibility note when triggered), Bound Params (passwords masked in Secure Mode), Row Count / Rows Affected, and Diagnostic Error (Vuln Mode only).
  - Build `/exercises/query-logic` interactive dry-run comparator.
- **Files:** `web/templates/partials/inspector.html`, `internal/model/trace.go`, `internal/web/handlers_portal.go`, `web/static/css/style.css`, `web/static/js/app.js`.
- **Dependencies:** Sprint 7.
- **Deliverables:** Live Query Inspector across all `/unsafe_*.php`, `/vuln/*`, and `/secure/*` pages.
- **Acceptance Criteria:** Every query displays accurate trace data; Secure Mode masks passwords; untrusted trace strings are strictly HTML-escaped.
- **Testing:** `httptest` assertions on inspector output in both modes.
- **Challenges:** Highlighting user input cleanly without introducing XSS.

### Sprint 8b: Prepared Statement Exercise (Task 4)
- **Objective:** Give students the hands-on part of SEED Task 4: turning a vulnerable query into a prepared statement.
- **Tasks:**
  - Implement `internal/vuln/defense.go`: takes the student's query, in which `$input_uname` and `$hashed_pwd` are pasted in as PHP would and `?` placeholders are bound, and runs it against a freshly seeded in-memory database.
  - Build `GET/POST /exercises/prepared-statement` with the vulnerable starting query, a value selector per placeholder, collapsible hints, pass/fail results, and the equivalent PHP once solved.
- **Files:** `internal/vuln/defense.go`, `internal/web/handlers_defense.go`, `web/templates/prepared_statement.html`.
- **Dependencies:** Sprint 8.
- **Acceptance Criteria:** `AT-4` passes; the student's own lab database is never touched.
- **Testing:** Unit tests for solved, vulnerable, and half-fixed queries; HTTP tests for the page.
- **Challenges:** Explaining common mistakes, such as `'?'` in quotes or swapped values, instead of only reporting failure.

### Sprint 9: Learning Portal, SEED Exercise Guides & Code Diffs
- **Objective:** Build the educational portal mapping directly to SEED Tasks 1, 2.1, 2.2, 2.3, 3.1, 3.2, and 3.3 plus Secure Mode comparisons.
- **Tasks:** Author `internal/exercises/catalog.go`, `web/templates/exercises_list.html`, `web/templates/exercise_detail.html` with objectives, exact `curl` / browser instructions, collapsible hints, observable checklists, and side-by-side vulnerable vs. secure Go/SQL snippets.
- **Files:** `internal/exercises/catalog.go`, `web/templates/exercises_list.html`, `web/templates/exercise_detail.html`, `internal/web/handlers_portal.go`.
- **Dependencies:** Sprint 8.
- **Deliverables:** Complete self-guided learning portal aligned with the SEED assignment PDF.
- **Acceptance Criteria:** All 7 SEED tasks + Query Logic guide render cleanly; every documented payload works verbatim against live endpoints.
- **Testing:** Catalog route tests verifying all slugs return `200 OK` and unknown slugs return `404`; every payload is taken from the catalog and run against the live endpoints; every code snippet is compared with the source file it names.
- **Challenges:** Keeping guide snippets in sync with `internal/vuln` and `internal/secure`.

### Sprint 10: Formal Acceptance Suite, Regression Tests & Security Audit
- **Objective:** Implement the complete automated acceptance & differential regression suite (`AT-1`–`AT-3.3`, `SR-2.1`–`SR-3.3`) and conduct a security/safety review.
- **Tasks:**
  - Create `internal/acceptance/seed_tasks_test.go` implementing every test case in [ACCEPTANCE_TESTS.md](./ACCEPTANCE_TESTS.md).
  - Create `internal/acceptance/regression_test.go` proving identical payloads succeed in Vuln Mode and fail safely in Secure Mode.
  - Run `go test -race ./...` and `go vet ./...`.
  - Audit `internal/secure` for zero string-concatenated SQL, verify `--secure-only` and loopback guards, and confirm zero real PII.
- **Files:** `internal/acceptance/lab_test.go` (test server and browser), `seed_tasks_test.go`, `regression_test.go`, `security_test.go`. Audit results are in [TEST_MATRIX.md](./TEST_MATRIX.md) Section 4.
- **Dependencies:** Sprint 9.
- **Deliverables:** Green formal acceptance and differential regression suite.
- **Acceptance Criteria:** 100% pass rate on `go test -race ./...` and `go vet ./...`; every row of [TEST_MATRIX.md](./TEST_MATRIX.md) Section 1 covered.
- **Testing:** Full test execution against `t.TempDir()` SQLite databases.
- **Challenges:** Ensuring complete test isolation so subtests never share mutated database state.

### Sprint 11: Cross-Platform Binary Packaging & Release Verification
- **Objective:** Build, package, and black-box verify standalone `CGO_ENABLED=0` release binaries for Windows 11, Linux, and macOS.
- **Tasks:**
  - Implement `tests/binary_e2e_test.go` (`//go:build e2e`) that builds the binary, copies it into an empty temp directory, launches it on an ephemeral localhost port, runs `BinE2E-1` through `BinE2E-3.3` + `BinE2E-RST` + `BinE2E-SAFE`, and shuts it down cleanly.
  - Add a simple release build script / GitHub Actions workflow matrix (`windows-latest`, `ubuntu-latest`, `macos-latest`) producing `sapling-windows-amd64.exe`, `sapling-linux-amd64`, `sapling-darwin-arm64`, and `sapling-darwin-amd64` with SHA-256 checksums.
  - Write `README.md` with zero-install binary instructions, `curl` examples, CLI flags, and safety warnings.
- **Files:** `tests/binary_e2e_test.go`, `scripts/release/main.go` (builds all downloads), `.github/workflows/release.yml` (tests every download on its own system; a `v*` tag prepares a draft release), `README.md`.
- **Dependencies:** Sprint 10.
- **Deliverables:** Verified, standalone binaries for Windows 11, Linux, and macOS + `README.md`.
- **Acceptance Criteria:** A student on Windows 11, Linux, or macOS without Go or any DB server installed can download the binary, launch it, and pass all 7 SEED tasks.
- **Testing:** `go test -tags=e2e -v ./tests/...` on Windows 11, Linux, and macOS.
- **Challenges:** Cross-platform process signal termination in Go E2E tests (Windows `Process.Kill()` vs Unix `SIGINT`).

---

## 10. Testing and Acceptance Criteria

Full specifications, exact payloads, and pass/fail criteria are maintained in:
- **[ACCEPTANCE_TESTS.md](./ACCEPTANCE_TESTS.md)** (Detailed 7-task specs + 6-layer testing architecture + distribution criteria)
- **[TEST_MATRIX.md](./TEST_MATRIX.md)** (Requirements-to-tests traceability & OS release matrix)

---

## 11. Risks, Limitations and Technical Considerations

| Risk / Limitation | Impact | Mitigation |
|---|---|---|
| **Exact Fixture Drift vs. Local Assignment PDF** | If the instructor's supplied PDF has slightly different initial salaries/SSNs than standard `sqllab_users.sql`, Task 1 outputs could differ slightly. | Fixtures follow the official `sqllab_users.sql`; compare them with the instructor's PDF if one is supplied. |
| **SQL Lexer Edge Cases in `mysqlcompat.go`** | Naive string replacement of `#` or `;` could corrupt valid string literals (`'Apt #4'`). | Use a proper state-machine tokenizer respecting `'...'`, `''`, `"..."`, `--`, and `/* ... */`, backed by thorough unit tests in Sprint 2. |
| **Windows SmartScreen / macOS Gatekeeper Warnings** | Unsigned release binaries may show OS warnings when downloaded. | Document how to run locally (or add optional code-signing in future releases) in `README.md`. |
| **Accidental Public Exposure** | Exposing `/unsafe_*.php` on a public network is dangerous. | Hard-fail on non-loopback binds unless `--allow-non-localhost` is passed; provide `--secure-only`. |
| **Destructive Queries in SQL Console** | Students experimenting in `/sql` could run `DELETE`/`DROP`. | `POST /lab/reset` and `sapling reset` re-run `schema.sql` (`CREATE TABLE IF NOT EXISTS`) and restore all 6 rows cleanly. |

---

## 12. Definition of Done (Complete Project)

- [ ] *(Windows and Linux x64 verified; macOS and Linux ARM wait for the first GitHub Actions run)* Standalone `CGO_ENABLED=0` binaries for **Windows 11, Linux, and macOS** launch with zero external dependencies (no Go, Docker, Apache, PHP, or MySQL) and auto-seed the `credential` table.
- [x] All **7 original SEED Labs tasks** (`AT-1` through `AT-3.3`) pass verbatim—including `GET /unsafe_home.php` via browser and `curl`, `#` comments, `SHA1()`, and stacked-query rejection (Task 2.3).
- [x] **SEED Task 4** (`AT-4`) can be completed in the browser: the starting query fails the checks and a correct prepared statement passes them.
- [x] All **Secure Mode** counterparts (`SR-2.1` through `SR-3.3`) neutralize every SEED payload using parameterized queries, `bcrypt`, and authorization checks.
- [x] The **SQL Query Inspector** and **Learning Portal** clearly explain every exercise and code difference.
- [x] `go test -race ./...`, `go vet ./...`, and `go test -tags=e2e ./tests/...` pass 100% against disposable local databases.
- [x] Default bind is strictly `127.0.0.1`, `--secure-only` disables all vulnerable endpoints, and `README.md` documents setup and safety guidelines.

---

## Recommended Starting Sprint

**Start with Sprint 1: Project Foundation, CLI Entrypoint & Configuration.**

Sprint 1 establishes the Go 1.23+ module, the `127.0.0.1` localhost safety guard, and the CLI subcommand skeleton (`serve` [default], `seed`, `reset`, `sql`, `version`) so that Sprint 2 can immediately plug in SQLite, `mysqlcompat.go`, and the 6 SEED fixtures on top of a safe, testable foundation.

# Formal Acceptance-Test Specification (`ACCEPTANCE_TESTS.md`)

This document defines the exact, verifiable acceptance tests for all **seven original SEED Labs SQL Injection tasks**, their **Secure Mode regression counterparts**, and **cross-platform binary distribution**.

> [!CAUTION]
> **Test Isolation Rule:** All automated tests exercising deliberately vulnerable SQL injection paths **must** run exclusively against ephemeral, local SQLite databases created inside `t.TempDir()` (or isolated temp folders for binary tests). No test may ever connect to a shared or external database.

---

## 1. Baseline Test Fixtures (Initial DB State)

Before every acceptance test, the database is initialized via `Reset()` to the canonical `credential` table state:
- `Alice` (`ID=1`, `EID=10000`, `Salary=20000`, `Password=SHA1("seedalice")`)
- `Boby` (`ID=2`, `EID=20000`, `Salary=30000`, `Password=SHA1("seedboby")`)
- `Ryan` (`ID=3`, `EID=30000`, `Salary=50000`, `Password=SHA1("seedryan")`)
- `Samy` (`ID=4`, `EID=40000`, `Salary=90000`, `Password=SHA1("seedsamy")`)
- `Ted` (`ID=5`, `EID=50000`, `Salary=110000`, `Password=SHA1("seedted")`)
- `Admin` (`ID=6`, `EID=99999`, `Salary=400000`, `Password=SHA1("seedadmin")`)

---

## 2. Original SEED Labs Tasks — Acceptance Specifications

### AT-1: Task 1 — Retrieve Alice's Complete Record
- **Preconditions:** Fresh seeded database; server running or CLI binary available.
- **Initial DB State:** Canonical baseline fixtures (`Alice` exists with `EID=10000`, `Salary=20000`, fictional `ssn`, `birth`, `Password`; blank contact fields and `nickname`).
- **Input / Operation:**
  - CLI: `sapling sql "SELECT * FROM credential WHERE Name='Alice';"`
  - Web SQL Console: `POST /sql` with `query=SELECT * FROM credential WHERE Name='Alice';` and the page's `csrf_token`
- **Expected HTTP Behavior:** `200 OK` on `/sql` (or exit code `0` on CLI).
- **Expected DB State:** Unchanged (read-only query).
- **Expected Application Output:** Exactly 1 row returned containing Alice's complete record (`ID=1`, `Name=Alice`, `EID=10000`, `Salary=20000`, `birth`, `ssn`, `PhoneNumber`, `Address`, `Email`, `nickname`, and 40-char SHA-1 `Password` hash).
- **Automated Verification Method:** Go test executes the query via both the SQL console handler (`httptest`) and CLI command, asserting 1 row and exact field values for `Alice`.

---

### AT-2.1: Task 2.1 — Web-Based Administrator Login Bypass
- **Preconditions:** Unauthenticated browser/HTTP client; Vulnerable Mode enabled.
- **Initial DB State:** Canonical baseline fixtures.
- **Input / Operation:** Submit login form (`GET /unsafe_home.php?username=Admin'#&Password=wrong`) — URL-encoded as `username=Admin%27%23&Password=wrong` (also verified with `admin'--`).
- **Expected HTTP Behavior:** `200 OK` with `Set-Cookie: sapling_vuln_sid=...`.
- **Expected DB State:** Unchanged.
- **Expected Application Output:**
  - Authenticated as `Admin`.
  - Page displays **all 6 employee records** (`Admin`, `Alice`, `Boby`, `Ryan`, `Samy`, `Ted`) including their salaries and SSNs.
  - Query Inspector shows executed SQL with `WHERE name = 'Admin'-- ...` (or rewritten from `#`).
- **Automated Verification Method:** Go `httptest` / HTTP client submits form with `Admin'#` and arbitrary password, asserts `200 OK`, session cookie present, and HTML body contains all 6 employee names and salaries.
- **Secure Regression (`SR-2.1`):** Submitting `Admin'#` to `POST /secure/login` returns `200 OK` (or `401`) with generic `"Invalid username or password"`, sets **no** session cookie, and reveals zero employee records.

---

### AT-2.2: Task 2.2 — Command-Line Login Bypass Using `curl`
- **Preconditions:** Server listening on `127.0.0.1:<port>`; unauthenticated client.
- **Initial DB State:** Canonical baseline fixtures.
- **Input / Operation:** Execute raw HTTP GET request equivalent to:
  ```bash
  curl -s 'http://127.0.0.1:<port>/unsafe_home.php?username=Admin%27%23&Password='
  ```
  (Also test `username=Admin%27%20%23&Password=` with URL-encoded space.)
- **Expected HTTP Behavior:** `200 OK`, `Content-Type: text/html; charset=utf-8`, `Set-Cookie: sapling_vuln_sid=...`.
- **Expected DB State:** Unchanged.
- **Expected Application Output:** HTML response body contains `Admin` welcome header and all 6 employee records (`Alice`, `Boby`, `Ryan`, `Samy`, `Ted`, `Admin`).
- **Automated Verification Method:** End-to-end test invokes `net/http.Get` (and in binary release tests, invokes the OS `curl` executable when available) against the live loopback server and verifies status `200` and all employee records in stdout/body.
- **Secure Regression (`SR-2.2`):** Equivalent request to `/secure/login` fails authentication and returns no employee records.

---

### AT-2.3: Task 2.3 — Stacked SQL Statements Execution Restriction
- **Preconditions:** Unauthenticated client targeting `unsafe_home.php` (and also tested on `unsafe_edit_backend.php`).
- **Initial DB State:** Canonical baseline fixtures (`Alice` has `Salary=20000`).
- **Input / Operation:** Attempt to append a second SQL statement via semicolon `;`:
  - `GET /unsafe_home.php?username=Admin'; UPDATE credential SET Salary=99999 WHERE Name='Alice'; #&Password=`
- **Expected HTTP Behavior:** `200 OK` (login page with error notice) or `400 Bad Request`; **no** authenticated session cookie issued.
- **Expected DB State:** **Unchanged.** `SELECT Salary FROM credential WHERE Name='Alice'` MUST still equal `20000`.
- **Expected Application Output:**
  - Login fails; employee records are **not** displayed.
  - Query Inspector / error panel explicitly reports that multi-statement (stacked) SQL execution is blocked (demonstrating the `mysqli::query()` restriction).
- **Automated Verification Method:** Automated test sends stacked query payload, asserts authentication failed, asserts error message explains multi-statement restriction, and directly queries SQLite to confirm `Alice`'s salary remains `20000`.

---

### AT-3.1: Task 3.1 — Modify Alice's Own Salary
- **Preconditions:** Client authenticated as `Alice` (`username=Alice`, `Password=seedalice`) via `/unsafe_home.php` with valid `sapling_vuln_sid` cookie.
- **Initial DB State:** Canonical baseline fixtures (`Alice` has `Salary=20000`).
- **Input / Operation:** Submit profile edit to `/unsafe_edit_backend.php` (or `/vuln/profile/edit`) with:
  - `NickName`: `AliceNew', Salary=100000 WHERE Name='Alice' #`
  - `Email`: `alice@seed.test`
  - `Address`: `100 Lab Way`
  - `PhoneNumber`: `555-0101`
  - `Password`: *(empty)*
- **Expected HTTP Behavior:** `302 Found` redirect to `/unsafe_home.php` (or `200 OK` updated profile page).
- **Expected DB State:**
  - `Alice`'s `Salary` is now `100000` and `nickname` is `AliceNew`.
  - All other employees' salaries remain unchanged (`Boby=30000`, `Admin=400000`, etc.).
- **Expected Application Output:** Reloading Alice's profile displays `Salary: 100000`.
- **Automated Verification Method:** Automated test logs in as `Alice`, submits the crafted `NickName`, queries SQLite directly to verify `Alice.Salary == 100000`, and verifies `Boby.Salary == 30000`.
- **Secure Regression (`SR-3.1`):** Submitting the identical payload to `POST /secure/profile/edit` stores the literal string `AliceNew', Salary=100000 WHERE Name='Alice' #` (or rejects it via validation) and `Alice.Salary` remains `20000`.

---

### AT-3.2: Task 3.2 — Modify Boby's Salary to 1
- **Preconditions:** Client authenticated as `Alice` (`ID=1`).
- **Initial DB State:** Canonical baseline fixtures (`Boby` has `Salary=30000`, `Alice` has `Salary=20000`).
- **Input / Operation:** Submit profile edit to `/unsafe_edit_backend.php` with:
  - `NickName`: `BobyPoor', Salary=1 WHERE Name='Boby' #`
  - Other fields: valid defaults; `Password`: *(empty)*.
- **Expected HTTP Behavior:** `302 Found` redirect (or `200 OK`).
- **Expected DB State:**
  - `Boby`'s `Salary` is now `1`.
  - `Alice`'s `Salary` remains `20000`.
- **Expected Application Output:** Logging in as `Boby` (or `Admin`) displays Boby's salary as `1`.
- **Automated Verification Method:** Automated test logs in as `Alice`, submits payload, queries SQLite asserting `Boby.Salary == 1` and `Alice.Salary == 20000`, then logs in as `Boby` and asserts rendered profile shows `1`.
- **Secure Regression (`SR-3.2`):** Submitting the identical payload to `POST /secure/profile/edit` as `Alice` leaves `Boby.Salary == 30000`.

---

### AT-3.3: Task 3.3 — Change Boby's Password and Authenticate Using New Password
- **Preconditions:** Client authenticated as `Alice` (`ID=1`).
- **Initial DB State:** Canonical baseline fixtures (`Boby` password is `SHA1("seedboby")`).
- **Input / Operation:**
  - **Variant A (Using SQL `SHA1()` function):** Submit profile edit as `Alice` with:
    `NickName`: `Hacked', Password=SHA1('newboby123') WHERE Name='Boby' #`
  - **Variant B (Using pre-computed SHA-1 hex digest):** Submit profile edit as `Alice` with:
    `NickName`: `Hacked', Password='<40-char-sha1-of-newboby123>' WHERE Name='Boby' #`
  - Then log out of Alice's session and authenticate on `/unsafe_home.php` with `username=Boby&Password=newboby123`.
- **Expected HTTP Behavior:** Profile edit succeeds (`302`/`200`); subsequent login as `Boby` with `newboby123` returns `200 OK` and sets a valid session cookie; login with old password `seedboby` fails.
- **Expected DB State:** `Boby.Password` equals `SHA1("newboby123")`. `Alice.Password` is unchanged.
- **Expected Application Output:** Authenticated dashboard displays Boby's profile (`EID=20000`, `Salary=30000`).
- **Automated Verification Method:** Automated test verifies **both** Variant A and Variant B against fresh resets: executes injection as `Alice`, verifies `Boby` login fails with `seedboby`, and verifies `Boby` login succeeds with `newboby123`.
- **Secure Regression (`SR-3.3`):** Submitting the identical payload to `POST /secure/profile/edit` as `Alice` leaves `Boby.PasswordBcrypt` unchanged; `Boby` cannot log in with `newboby123` and still logs in with `seedboby`.

---

### AT-4: Task 4 — Fix the Query with a Prepared Statement
- **Preconditions:** Vulnerable Mode enabled; any state of the lab database.
- **Input / Operation:** Submit a query and the value for each `?` to `POST /exercises/prepared-statement` (with the page's `csrf_token`).
- **Checks run on every submission** (against a throwaway in-memory database with the baseline fixtures):
  1. `Alice` / `seedalice` and `Boby` / `seedboby` each return exactly their own row.
  2. `Alice` with a wrong password returns nothing.
  3. `Admin'#`, `' OR 1=1 #`, a stacked `UPDATE`, and the ordinary name `O'Brien` return nothing **and** cause no SQL error.
  4. No variable is pasted into the SQL text.
- **Expected Results:**
  - The unmodified starting query passes the normal logins and fails the attack checks.
  - `... WHERE name = ? AND Password = ?` bound to `$input_uname`, `$hashed_pwd` passes everything.
  - Binding only the username still fails check 4.
  - `'?'` in quotes, a missing value, and non-`SELECT` statements are refused with an explanation.
- **Expected DB State:** The student's lab database is unchanged.

---

## 3. Automated Testing Architecture

```mermaid
flowchart TD
    Unit["1. Unit Tests (go test ./internal/...)"] --> Integ["2. HTTP Handler Integration Tests (httptest)"]
    Integ --> E2E["3. 7-Task SEED Acceptance Suite (internal/acceptance)"]
    E2E --> Reg["4. Vuln vs. Secure Differential Regression Suite"]
    Reg --> Reset["5. DB Reset & Fixture Integrity Tests"]
    Reset --> Bin["6. Compiled Binary Black-Box E2E Tests (CI / Release)"]
```

| Layer | Package / Target | Scope |
|---|---|---|
| **1. Unit Tests** | `internal/config`, `internal/db`, `internal/auth`, `internal/model` | Localhost guard, `mysqlcompat` lexer (`#` rewrite, `SHA1()`, stacked query blocker), idempotent `Seed()`/`Reset()`, session isolation, CSRF. |
| **2. Handler Integration Tests** | `internal/web` | Route registration, `--secure-only` 404 enforcement, template escaping, Query Inspector rendering. |
| **3. 7-Task SEED Acceptance Suite** | `internal/acceptance/seed_tasks_test.go` | Dedicated table-driven suite executing `AT-1` through `AT-3.3` end-to-end against an `httptest.NewServer` backed by a `t.TempDir()` SQLite DB. |
| **4. Differential Regression Tests** | `internal/acceptance/regression_test.go` | Verifies every exploit payload (`AT-2.1`–`AT-3.3`) succeeds on Vulnerable endpoints and fails safely on Secure endpoints (`SR-2.1`–`SR-3.3`). |
| **5. Reset & Fixture Verification** | `internal/db/seed_test.go` & `internal/web` | Mutates/deletes records via SQLi, triggers `go run . reset` and `POST /lab/reset`, verifies exact restoration of all 6 SEED fixtures. |
| **6. Compiled Binary Black-Box Tests** | `tests/binary_e2e_test.go` (build-tagged `//go:build e2e`) | Compiles the actual OS binary (`CGO_ENABLED=0`), launches it in a temp working directory with `--port 0` (or ephemeral port) and `--db <tmp>/sapling.db`, executes `AT-1` through `AT-3.3` over real `127.0.0.1` TCP sockets, and verifies clean shutdown. |

---

## 4. Distribution Acceptance Criteria (Windows 11, Linux, macOS)

A release build is **only** considered SEED-compatible when all of the following pass on a clean environment **without Go, SQLite CLI, MySQL, Apache, PHP, or Docker installed**:

1. **Build Targets (`CGO_ENABLED=0`):**
   - Windows 11: `sapling-windows-amd64.exe`
   - Linux: `sapling-linux-amd64` (and `arm64`)
   - macOS: `sapling-darwin-arm64` and `sapling-darwin-amd64`
2. **Zero-Config Launch:** Running `./sapling serve` (or double-clicking `sapling.exe` with default action `serve`) automatically creates `./data/sapling.db`, initializes `credential`, seeds all 6 baseline employees, and listens on `http://127.0.0.1:8080`.
3. **Full 7-Task Execution:** All 7 acceptance tests (`AT-1` through `AT-3.3`) + `POST /lab/reset` pass against the compiled binary on Windows 11, Linux, and macOS (automated via GitHub Actions matrix or local release verification script).
4. **No External Runtime Dependencies:** Binary embeds all HTML templates, CSS, JS, and `schema.sql` via `//go:embed` and runs cleanly when copied to an empty directory.

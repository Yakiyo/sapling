# SEED Labs Compatibility Specification (`COMPATIBILITY_SPEC.md`)

**Reference Baseline:** SEED Labs 20.04 — *SQL Injection Attack Lab* (`Web_SQL_Injection`)  
**Target Replacement:** Self-contained Go + SQLite single-binary web application

---

## 0. Locked Version Baseline & Freeze Policy

To prevent ongoing compatibility drift across upstream database releases, this project targets **fixed, pinned versions only**:

| Component | Locked Version | Rationale |
|---|---|---|
| **Reference MySQL Target** | **MySQL 8.0 (LTS)** | Matches the SEED Labs 20.04 `Web_SQL_Injection` container (`--default-authentication-plugin=mysql_native_password`, `utf8mb4_0900_ai_ci` case-insensitive collation, `#` comments, `SHA1()`, and PHP `mysqli::query()` single-statement enforcement). |
| **SQLite Driver (Go Module)** | **`modernc.org/sqlite v1.37.0`** | Pinned explicitly in `go.mod` / `go.sum` (pure Go, `CGO_ENABLED=0`). |
| **Embedded SQLite Engine** | **SQLite 3.49.1** | Bundled deterministically inside `modernc.org/sqlite v1.37.0`; asserted in automated tests via `SELECT sqlite_version()`. |
| **Go Language Baseline** | **Go 1.23+** | Minimum module version (`go 1.23.0` in `go.mod`) for enhanced `http.ServeMux` routing. |

> [!IMPORTANT]
> **Version Freeze Policy:** All SQL compatibility rules (`internal/db/mysqlcompat.go`), fixtures, and acceptance tests are engineered **strictly for MySQL 8.0 compatibility on `modernc.org/sqlite v1.37.0` (SQLite 3.49.1)**. Do not upgrade `modernc.org/sqlite` or chase MySQL 8.4/9.x changes unless a critical security fix requires it, and only after re-running the full 7-task acceptance suite.

---

## 1. Compatibility Objective

This platform must function as a **practical drop-in replacement** for the original SEED Labs SQL Injection Attack Lab. A student following the original SEED assignment instructions—including browser forms, `curl` commands, SQLite/SQL queries, and MySQL-style `#` comment payloads—must be able to complete all seven original tasks without modifying their workflow or installing Docker, Apache, PHP, or MySQL.

---

## 2. Database Schema & Baseline Fixtures

### Table Name & Columns
To preserve verbatim compatibility with Task 1 (`SELECT * FROM credential WHERE Name='Alice';`) and Tasks 2–3, the primary table **must** be named **`credential`** with the exact column names used in SEED Labs `sqllab_users.sql`:

| Column | SQLite Type & Constraints | Purpose |
|---|---|---|
| `ID` | `INTEGER PRIMARY KEY AUTOINCREMENT` | Unique numeric row ID (used in `WHERE ID=$id`) |
| `Name` | `TEXT UNIQUE NOT NULL COLLATE NOCASE` | Employee username / login name (`Admin`, `Alice`, `Boby`, etc.); `COLLATE NOCASE` matches MySQL default case-insensitive comparison |
| `EID` | `TEXT UNIQUE NOT NULL COLLATE NOCASE` | Employee ID (`10000`, `20000`, etc.) |
| `Salary` | `INTEGER NOT NULL CHECK (typeof(Salary) = 'integer')` | Annual salary (target of Tasks 3.1 & 3.2); the check rejects text such as `'abc'`, matching MySQL 8.0 strict mode |
| `birth` | `TEXT NOT NULL` | Birth date (`M/D`, as in the SEED file) |
| `ssn` | `TEXT NOT NULL` | Fictional Social Security Number |
| `PhoneNumber` | `TEXT NOT NULL` | Fictional phone number |
| `Address` | `TEXT NOT NULL` | Fictional street address |
| `Email` | `TEXT NOT NULL` | Fictional email address |
| `nickname` | `TEXT NOT NULL` | Display nickname (primary injection vector in Task 3) |
| `Password` | `TEXT NOT NULL` | **40-character lowercase SHA-1 hex digest** (used by Vulnerable Mode for exact SEED Task 2 & Task 3.3 compatibility) |
| `PasswordBcrypt` | `TEXT NOT NULL` | **Salted `bcrypt` hash** (used exclusively by Secure Mode; hidden from vulnerable `SELECT *` projections or excluded from Task 1 display view) |

> [!NOTE]
> **Fixture Source:** Values are copied from the official `Labsetup/image_mysql/sqllab_users.sql`. The table printed in the SEED handout differs for some rows (for example, Boby's salary is 50000 there); the SQL file wins because it is what students see in the real lab.

### Baseline Employee Fixtures (`sqllab_users` Equivalent)

| ID | Name | EID | Initial Plaintext Password | `Password` (SHA-1 Hex) | Initial Salary | Role / Notes |
|---:|---|---|---|---|---:|---|
| 1 | `Alice` | `10000` | `seedalice` | `sha1("seedalice")` | `20000` | Primary low-privilege employee (Tasks 1, 3.1, 3.2, 3.3) |
| 2 | `Boby` | `20000` | `seedboby` | `sha1("seedboby")` | `30000` | Target employee (Alice's manager; Tasks 3.2 & 3.3) |
| 3 | `Ryan` | `30000` | `seedryan` | `sha1("seedryan")` | `50000` | Standard employee |
| 4 | `Samy` | `40000` | `seedsamy` | `sha1("seedsamy")` | `90000` | Standard employee |
| 5 | `Ted` | `50000` | `seedted` | `sha1("seedted")` | `110000` | Standard employee |
| 6 | `Admin` | `99999` | `seedadmin` | `sha1("seedadmin")` | `400000` | Administrator; login displays **all** employee records |

All records use SEED's fictional birth dates and SSNs. As in the original file, `PhoneNumber`, `Address`, `Email`, and `nickname` start blank.

---

## 3. HTTP Routes, Methods & Form Parameter Compatibility

To support both the original SEED Labs assignment instructions (including Task 2.2 `curl` commands) and the modern dual-mode learning portal, the server mounts **drop-in SEED compatibility routes** alongside the clean `/vuln/*` and `/secure/*` routes:

| Original SEED Route | Modern Alias | HTTP Method(s) | Exact Parameter Names | Behavior |
|---|---|---|---|---|
| `GET /index.html` | `GET /vuln/login` | `GET` | — | Renders the Employee Login page |
| `GET /unsafe_home.php` | `GET /vuln/home` | `GET` (and `POST` fallback) | `username`, `Password` | Authenticates via vulnerable `SELECT`; sets session cookie; if `Name == 'Admin'` renders **all** employee records, else renders only the logged-in employee's record |
| `GET /unsafe_edit_frontend.php` | `GET /vuln/profile/edit` | `GET` | — | Renders the Edit Profile form for the logged-in user |
| `GET /unsafe_edit_backend.php` | `POST /vuln/profile/edit` | `GET` and `POST` | `NickName`, `Email`, `Address`, `PhoneNumber`, `Password` | Executes vulnerable `UPDATE credential SET ... WHERE ID=<session_id>` and redirects to home/profile |
| `GET /logoff.php` (also `/logout.php`) | `POST /vuln/logout` | `GET` / `POST` | — | Destroys vulnerable session and redirects to login |
| `GET /sql` & CLI `sapling sql` | — | `GET` / `POST` / CLI | `query` | Built-in SQL Console enabling **Task 1** without requiring external `mysql` or `sqlite3` binaries |

### Exact Vulnerable SQL Query Templates

1. **Login (`unsafe_home.php` / Tasks 2.1, 2.2, 2.3):**
   ```sql
   SELECT id, name, eid, salary, birth, ssn, phonenumber, address, email, nickname
   FROM credential
   WHERE name = '<username>' AND Password = '<sha1(Password)>'
   ```
   *(If the returned row has `Name == "Admin"` case-insensitively, the page subsequently queries and displays all rows from `credential`, matching original SEED Labs `unsafe_home.php`.)*

2. **Profile Edit (`unsafe_edit_backend.php` / Tasks 3.1, 3.2, 3.3):**
   - When `Password` input is non-empty:
     ```sql
     UPDATE credential
     SET nickname='<NickName>', email='<Email>', address='<Address>',
         Password='<sha1(Password)>', PhoneNumber='<PhoneNumber>'
     WHERE ID=<session_id>
     ```
   - When `Password` input is empty (the common case in Tasks 3.1–3.3):
     ```sql
     UPDATE credential
     SET nickname='<NickName>', email='<Email>', address='<Address>',
         PhoneNumber='<PhoneNumber>'
     WHERE ID=<session_id>
     ```
   *(Note: If a student injects into `NickName` such as `', salary=1 WHERE name='Boby' #`, the trailing `email=... WHERE ID=...` is commented out, cleanly updating Boby's row!)*

---

## 4. MySQL vs. SQLite Compatibility Investigation

Before committing to SQLite (`modernc.org/sqlite`), every MySQL behavior relied upon by the 7 SEED tasks was evaluated against native SQLite 3:

| # | Behavior Area | Original MySQL (SEED Labs) | Native SQLite (`modernc.org/sqlite`) | Breaks SEED Task? | Resolution / Compatibility Layer Design |
|---|---|---|---|---|---|
| 1 | **`#` Comment Syntax** | `#` starts a line comment outside quotes (`Admin'#`, `... WHERE name='Boby' #`). | **Syntax error:** `#` is not a valid comment token in SQLite (only `--` and `/* */`). | **YES** (Tasks 2.1, 2.2, 3.1, 3.2, 3.3) | Implement a quote-aware SQL preprocessor (`mysqlcompat.RewriteComments`) that converts `#` outside single/double-quoted string literals to `--`. Inside quotes (e.g., `'Apt #4'`), `#` is preserved untouched. |
| 2 | **`SHA1()` SQL Function** | Built-in `SHA1('text')` returns 40-char lowercase hex SHA-1. | **Missing:** SQLite has no built-in `SHA1()` function. | **YES** (Task 3.3 if student writes `Password=SHA1('newpw')`) | Register deterministic scalar function `SHA1` on `modernc.org/sqlite` via `sqlite.RegisterDeterministicScalarFunction("SHA1", 1, ...)`. Works for both `SHA1(...)` and `sha1(...)`. |
| 3 | **Stacked Queries & `;` Restriction** | PHP `mysqli::query()` **forbids** multiple statements per call and returns an error on stacked queries. | `db.Exec()` **executes** multiple semicolon-separated statements; `db.Query()` executes only the first and silently ignores the rest. | **YES** (Task 2.3 requires stacked queries to be **rejected** with an error) | Implement a quote- and comment-aware statement splitter (`mysqlcompat.RejectStackedStatements`) called before every vulnerable query execution. If >1 non-empty statement exists, return a clear error (`multi-statement execution is disabled`) without executing *any* statement. |
| 4 | **Case-Insensitive Matching** | Default MySQL collation (`_ci`) matches `'admin'` to `'Admin'` and `'alice'` to `'Alice'`. | Default SQLite `TEXT` uses `BINARY` (case-sensitive). | **YES** (Tasks 2.1, 2.2, 3.1–3.3 if student types lowercase `admin`, `alice`, `boby`) | Define `Name` and `EID` columns with `COLLATE NOCASE` in `schema.sql`. SQL column names in SQLite are already case-insensitive (`Salary` == `salary`, `Password` == `password`). |
| 5 | **String Quoting & Escaping** | Single quotes delimit strings; `''` escapes a quote; MySQL also supports `\'` backslash escaping by default. | Single quotes delimit strings; `''` escapes a quote; backslash `\` is a literal character. | **Minor** (standard SEED payloads use `'`, not `\'`) | Document that SQLite follows standard ANSI SQL quoting (`''`). Standard SEED payloads (`Admin'#`, `', salary=1 WHERE name='Boby' #`) do not rely on backslash escaping and work identically. |
| 6 | **`UPDATE` Statement Behavior** | Single-table `UPDATE ... SET ... WHERE ...` modifies all matching rows; setting `Salary=1` or `Salary='1'` both work. | Identical single-table `UPDATE` semantics; SQLite integer affinity coerces `'1'` to `1` seamlessly. | **NO** | Native SQLite behavior is fully compatible. |
| 7 | **HTTP Parameter Encoding** | Apache + PHP decodes `GET` query params (`%27` -> `'`, `%20` -> ` `, `%23` -> `#`, `+` -> ` `). | Go `r.URL.Query().Get(...)` decodes RFC 3986 percent-encoding and `+` identically. | **NO** | Native Go `net/http` `r.URL.Query()` matches PHP `$_GET` behavior verbatim. |
| 8 | **Task 1 CLI Commands (`USE`, `SHOW`, `DESCRIBE`)** | MySQL CLI supports `use sqllab_users;`, `SHOW DATABASES;`, `SHOW TABLES;`, `SHOW COLUMNS FROM credential;`, and `DESCRIBE credential;`. | SQLite uses `.tables` / `PRAGMA table_info(credential);`. | **Partial** (Task 1 exploratory commands) | In the built-in `sapling sql` CLI and `/sql` web console, translate `SHOW TABLES` -> `SELECT name FROM sqlite_master WHERE type='table'`, `DESCRIBE` / `SHOW COLUMNS` -> `PRAGMA table_info(<table>)`, and answer `use sqllab_users;` and `SHOW DATABASES;` with a fixed row. `PasswordBcrypt` is hidden from `SELECT *` and `DESCRIBE` unless named in the query. |
| 9 | **`\|\|` and `&&` Operators** | Logical OR and AND by default. | `\|\|` concatenates strings; `&&` is a syntax error. | **Partial** (alternative payloads such as `' \|\| 1=1 #`) | Rewrite both to `OR` / `AND` outside quotes and comments (`mysqlcompat.RewriteOperators`), in Vulnerable Mode and the SQL console only. |

### Architectural Verdict: Keep SQLite + Minimal Compatibility Layer
**Verdict:** SQLite (`modernc.org/sqlite`) **can faithfully reproduce 100% of all seven original SEED Labs outcomes** when paired with a small, well-tested compatibility layer (`internal/db/mysqlcompat.go`, ~120 lines of pure Go) providing:
1. Registered `SHA1(text)` scalar function.
2. `COLLATE NOCASE` on `Name` and `EID`.
3. Quote-aware `#` -> `--` comment translation (applied only to Vulnerable Mode & SQL Console, never to Secure Mode).
4. Quote- and comment-aware multi-statement rejection (faithfully enforcing PHP `mysqli::query()`'s Task 2.3 restriction).

This preserves the **zero-dependency, single-binary** goal while avoiding silent behavioral drift from the original SEED assignment.

---

## 5. Secure Counterpart Equivalence

Every vulnerable SEED endpoint has a hardened counterpart under `/secure/*`:
- **Parameterized Queries:** All SQL statements use `?` placeholders; the MySQL `#` rewrite layer is **not** invoked in Secure Mode.
- **Modern Password Hashing:** Secure Mode authenticates against `PasswordBcrypt` using `bcrypt.CompareHashAndPassword` in Go memory rather than comparing SHA-1 hashes in SQL.
- **Authorization & Least Privilege:** `/secure/profile/edit` binds `WHERE ID = ?` strictly from the authenticated server-side session and only updates allowlisted profile fields (`nickname`, `email`, `address`, `phonenumber`).
- **Safe Error Handling:** Database errors are logged server-side and never leaked to the HTTP response body in Secure Mode.
- **Shared Table (Known Limit):** Both modes read the same `credential` table, so an injection in Vulnerable Mode can still rewrite rows that Secure Mode trusts (for example `Name` or `PasswordBcrypt`). This is intentional: Secure Mode demonstrates that its *own* endpoints resist injection, not that it survives another application with write access to its database. Use `POST /lab/reset` to restore a clean state before comparing modes.

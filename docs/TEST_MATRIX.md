# Traceability & Release Test Matrix (`TEST_MATRIX.md`)

## 1. Requirements-to-Tests Traceability Matrix

| SEED Task | Requirement Summary | Primary Route / Interface | Vuln Acceptance Test | Secure Regression Test | Binary E2E Test | Implementation Sprint(s) |
|---|---|---|---|---|---|---|
| **Task 1** | Retrieve Alice's complete record via SQL | `sapling sql` & `POST /sql` | `AT-1` (`TestTask1_RetrieveAlice`, CLI: `TestRun_SQLCommand_AT1`) | N/A (Read-only SQL console) | `BinE2E-1` | Sprint 2, Sprint 6 |
| **Task 2.1** | Web-based Admin login bypass (`Admin'#`) | `GET /unsafe_home.php` (`/vuln/login`) | `AT-2.1` (`TestTask2_1_WebAdminBypass`) | `SR-2.1` (`TestSecure_AdminBypassBlocked`) | `BinE2E-2.1` | Sprint 2, Sprint 5, Sprint 6 |
| **Task 2.2** | CLI login bypass via `curl` GET request | `GET /unsafe_home.php?username=...&Password=` | `AT-2.2` (`TestTask2_2_CurlAdminBypass`) | `SR-2.2` (`TestSecure_CurlBypassBlocked`) | `BinE2E-2.2` | Sprint 2, Sprint 6 |
| **Task 2.3** | Stacked SQL queries rejected (`;` restriction) | `GET /unsafe_home.php` & `/unsafe_edit_backend.php` | `AT-2.3` (`TestTask2_3_StackedQueryBlocked`) | `SR-2.3` (`TestSecure_StackedQueryBlocked`) | `BinE2E-2.3` | Sprint 2, Sprint 6, Sprint 7 |
| **Task 3.1** | Modify Alice's own salary via `UPDATE` SQLi | `/unsafe_edit_backend.php` (`/vuln/profile/edit`) | `AT-3.1` (`TestTask3_1_ModifyAliceSalary`) | `SR-3.1` (`TestSecure_AliceSalaryProtected`) | `BinE2E-3.1` | Sprint 2, Sprint 5, Sprint 7 |
| **Task 3.2** | Modify Boby's salary to `1` as Alice | `/unsafe_edit_backend.php` (`/vuln/profile/edit`) | `AT-3.2` (`TestTask3_2_ModifyBobySalary`) | `SR-3.2` (`TestSecure_BobySalaryProtected`) | `BinE2E-3.2` | Sprint 2, Sprint 5, Sprint 7 |
| **Task 3.3** | Overwrite Boby's password (`SHA1`) & log in as Boby | `/unsafe_edit_backend.php` + `/unsafe_home.php` | `AT-3.3` (`TestTask3_3_BobyPasswordTakeover`) | `SR-3.3` (`TestSecure_BobyPasswordProtected`) | `BinE2E-3.3` | Sprint 2, Sprint 5, Sprint 7 |
| **Task 4** | Fix the login query with a prepared statement | `/exercises/prepared-statement` | `AT-4` (`TestTask4_FixTheQuery`, `TestCheckDefense`) | N/A (the exercise is the defense) | `BinE2E-4` | Sprint 8b |
| **Query Logic** | Inspect intended vs. executed SQL & bound params | Query Inspector on all routes + `/exercises/query-logic` | `AT-QL` (`TestQueryInspector_VulnMode_AT_QL`) | `SR-QL` (`TestQueryInspector_SecureModeRedacted_SR_QL`) | `BinE2E-QL` | Sprint 3, Sprint 8 |
| **DB Reset** | Idempotent seed & repeatable reset after exploits | `sapling reset` & `POST /lab/reset` | `AT-RST` (`TestDBReset_RestoresFixtures`) | `AT-RST` | `BinE2E-RST` | Sprint 2, Sprint 7 |
| **Safety** | Loopback-only default bind & `--secure-only` | CLI flags (`--host`, `--secure-only`) | `AT-SAFE` (`TestSafety_LoopbackAndSecureOnly`) | `AT-SAFE` | `BinE2E-SAFE` | Sprint 1, Sprint 6, Sprint 10 |

---

## 2. Original SEED Tasks to Implementation Sprints Mapping

| Sprint | Title | SEED Tasks Enabled / Completed | Key Compatibility Milestones |
|---|---|---|---|
| **Sprint 1** | Project Foundation, CLI Entrypoint & Configuration | Safety Foundation | `127.0.0.1` loopback guard, CLI subcommands (`serve`, `seed`, `reset`, `sql`, `version`) |
| **Sprint 2** | SQLite Integration, MySQL Compatibility Layer & SEED Fixtures | Foundation for **Tasks 1–3.3** | `credential` table (`COLLATE NOCASE`), 6 SEED fixtures (`Admin`, `Alice`, `Boby`, `Ryan`, `Samy`, `Ted`), `SHA1()` SQL function, `#` -> `--` comment rewriter, stacked-query blocker |
| **Sprint 3** | Domain Models, Query Tracing & Base Web Shell | Query Inspector Foundation | `Employee`/`Credential` model, `QueryTrace`, embedded `html/template` layout & mode banners |
| **Sprint 4** | Session Management, Cookies & CSRF Protection | Session Isolation | Mode-scoped cookies (`sapling_vuln_sid`, `sapling_secure_sid`), auth middleware |
| **Sprint 5** | Secure Employee Application (`/secure/*`) | Secure Counterparts (`SR-2.1`–`SR-3.3`) | Parameterized queries, `bcrypt`, RBAC, allowlisted `UPDATE`, dedicated password change |
| **Sprint 6** | Vulnerable Auth, SEED GET Routes & SQL Console | **Task 1, Task 2.1, Task 2.2, Task 2.3** | `/unsafe_home.php` (`GET` with `username`/`Password`), Admin all-records view, `sapling sql` & `/sql` console, stacked query rejection |
| **Sprint 7** | Vulnerable Profile Edit (`UPDATE` SQLi) & DB Reset | **Task 3.1, Task 3.2, Task 3.3** | `/unsafe_edit_frontend.php`, `/unsafe_edit_backend.php` (`NickName`, `Email`, `Address`, `PhoneNumber`, `Password`), `POST /lab/reset` |
| **Sprint 8** | SQL Query Inspector & Interactive Logic Lab | Exercise 6 / Query Visibility | Live SQL trace drawer showing `#` rewrite, stacked-query errors, and parameterized `?` comparison |
| **Sprint 8b** | Prepared Statement Exercise | **Task 4** | Student-written query checked against logins and attacks on an in-memory database |
| **Sprint 9** | Learning Portal, SEED Exercise Guides & Code Diffs | Educational Curriculum | Exercise guides mapped 1-to-1 to SEED Tasks 1, 2.1–2.3, 3.1–3.3 with collapsible hints & diffs |
| **Sprint 10** | Formal Acceptance Suite, Regression Tests & Security Audit | Full `AT-1`–`AT-3.3` & `SR-2.1`–`SR-3.3` | Automated 7-task acceptance suite, differential vuln-vs-secure regression matrix, `go test -race` |
| **Sprint 11** | Cross-Platform Binary Packaging & Release Verification | Distribution Acceptance | `CGO_ENABLED=0` binaries for Windows 11, Linux, macOS + black-box `BinE2E` suite + `README.md` |

---

## 3. Cross-Platform Release Verification Matrix

| Target OS | Architecture | Artifact Filename | Build Flags | Automated Verification Checks |
|---|---|---|---|---|
| **Windows 11** | `amd64` | `sapling-windows-amd64.exe` | `GOOS=windows GOARCH=amd64 CGO_ENABLED=0` | Launch in empty temp dir -> auto-seed -> `BinE2E-1` through `BinE2E-3.3` + `BinE2E-RST` + `BinE2E-SAFE` -> clean shutdown |
| **Linux** | `amd64` | `sapling-linux-amd64` | `GOOS=linux GOARCH=amd64 CGO_ENABLED=0` | Launch in empty temp dir -> auto-seed -> `BinE2E-1` through `BinE2E-3.3` + `curl` check + `BinE2E-RST` + clean shutdown |
| **Linux** | `arm64` | `sapling-linux-arm64` | `GOOS=linux GOARCH=arm64 CGO_ENABLED=0` | Same checks as Linux `amd64`, on GitHub's `ubuntu-24.04-arm` runner |
| **macOS** | `arm64` (Apple Silicon) | `sapling-darwin-arm64` | `GOOS=darwin GOARCH=arm64 CGO_ENABLED=0` | Launch in empty temp dir -> auto-seed -> `BinE2E-1` through `BinE2E-3.3` + `curl` check + `BinE2E-RST` + clean shutdown |
| **macOS** | `amd64` (Intel) | `sapling-darwin-amd64` | `GOOS=darwin GOARCH=amd64 CGO_ENABLED=0` | Launch in empty temp dir -> auto-seed -> `BinE2E-1` through `BinE2E-3.3` + `curl` check + `BinE2E-RST` + clean shutdown |

---

## 4. Security Audit (Sprint 10)

| Area | Result | Kept in place by |
|---|---|---|
| SQL in `internal/secure` | Every statement is a constant with bound `?` values; the package uses no code from `internal/vuln` or `internal/db` | `TestAudit_SecureSQLIsConstant` |
| Sessions and access | A vulnerable-mode session never opens a secure page; employees see only their own record | `TestAudit_SecurePagesNeedTheirOwnLogin` |
| Password exposure | Passwords and hashes never appear on secure pages or in their Query Inspector | `TestAudit_SecureAppHidesPasswords` |
| `--secure-only` and loopback guard | All vulnerable routes return 404; non-loopback hosts are refused by default | `TestSafety_LoopbackAndSecureOnly`, `TestHandler_RejectsForeignHostHeader` |
| Personal data | Only SEED's fictional records; contact fields are blank | `TestAudit_NoRealPersonalData` |
| Framing and content (**fixed**) | Pages could be framed by another site; all responses now send `Content-Security-Policy`, `X-Frame-Options`, and `Referrer-Policy` | `TestAudit_ResponseHeaders` |
| Browser cache (**fixed**) | Secure employee pages could stay cached after logging out; they now send `Cache-Control: no-store` | `TestAudit_ResponseHeaders` |
| Bind banner (**fixed**) | The portal said "Bound strictly to loopback" even when other computers could reach it | `TestBanner_SaysWhenNotLoopback` |

**Accepted for a local lab:** no limit on login attempts, no HTTPS (so cookies lack the `Secure` flag), and both apps share one `credential` table, so an attack in the vulnerable app can change what the secure app shows.

**Dependencies:** the GitHub workflow runs `govulncheck` on every change, and a draft release is only created if it passes.

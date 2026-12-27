# Sapling

**Sapling** is a self-contained, single-binary SQL Injection learning platform written in Go + SQLite (`modernc.org/sqlite`), designed as a practical drop-in replacement for the **SEED Labs 20.04 SQL Injection Attack Lab** (`Web_SQL_Injection`)—without requiring Docker, WSL, Apache, PHP, or a standalone MySQL server.

> **Educational Use Only:** Sapling intentionally includes vulnerable SQL injection endpoints isolated under `/vuln/*` and SEED compatibility routes (`/unsafe_*.php`). It binds strictly to `127.0.0.1` by default and uses exclusively fictional employee data. Never expose vulnerable mode to public networks.

## Project Status

Sprints 1–10 of 11 are done: the vulnerable SEED app (Tasks 1–3.3), the Task 4 prepared-statement exercise, the secure counterpart, the SQL console, the Query Inspector, and the exercise guides (`/exercises`) all work, and a formal acceptance suite covers every task. Release binaries are still to come.

## Planning & Specifications

- [docs/PROJECT_PLAN.md](./docs/PROJECT_PLAN.md) — Architecture, directory layout, and 11-sprint roadmap
- [docs/COMPATIBILITY_SPEC.md](./docs/COMPATIBILITY_SPEC.md) — Locked MySQL 8.0 ↔ SQLite 3.49.1 (`modernc.org/sqlite v1.37.0`) compatibility layer, `credential` schema, and SEED fixtures
- [docs/ACCEPTANCE_TESTS.md](./docs/ACCEPTANCE_TESTS.md) — Formal acceptance-test specifications for all 7 SEED tasks (`AT-1`–`AT-3.3`) and Secure Mode regressions (`SR-2.1`–`SR-3.3`)
- [docs/TEST_MATRIX.md](./docs/TEST_MATRIX.md) — Requirements-to-tests traceability, SEED-task-to-sprint mapping, and Windows 11 / Linux / macOS release matrix

## Quickstart

Requires Go 1.23+ until release binaries are available.

```bash
go run .                 # start on http://127.0.0.1:8080, seeding ./data/sapling.db on first run
go run . --secure-only   # secure app only: no vulnerable routes and no SQL console
go run . sql "SELECT * FROM credential WHERE Name='Alice';"
go run . reset           # rebuild the database with the 6 baseline employees
```

After pulling changes, run `reset` once so an existing database picks up schema updates.

# Sapling

**Sapling** is a self-contained, single-binary SQL Injection learning platform written in Go + SQLite (`modernc.org/sqlite`), designed as a practical drop-in replacement for the **SEED Labs 20.04 SQL Injection Attack Lab** (`Web_SQL_Injection`)—without requiring Docker, WSL, Apache, PHP, or a standalone MySQL server.

> **Educational Use Only:** Sapling intentionally includes vulnerable SQL injection endpoints isolated under `/vuln/*` and SEED compatibility routes (`/unsafe_*.php`). It binds strictly to `127.0.0.1` by default and uses exclusively fictional employee data. Never expose vulnerable mode to public networks.

## Project Status

Repository initialized and planning specifications locked. Ready for **Sprint 1**.

## Planning & Specifications

- [docs/PROJECT_PLAN.md](./docs/PROJECT_PLAN.md) — Architecture, directory layout, and 11-sprint roadmap
- [docs/COMPATIBILITY_SPEC.md](./docs/COMPATIBILITY_SPEC.md) — Locked MySQL 8.0 ↔ SQLite 3.49.0 (`modernc.org/sqlite v1.37.0`) compatibility layer, `credential` schema, and SEED fixtures
- [docs/ACCEPTANCE_TESTS.md](./docs/ACCEPTANCE_TESTS.md) — Formal acceptance-test specifications for all 7 SEED tasks (`AT-1`–`AT-3.3`) and Secure Mode regressions (`SR-2.1`–`SR-3.3`)
- [docs/TEST_MATRIX.md](./docs/TEST_MATRIX.md) — Requirements-to-tests traceability, SEED-task-to-sprint mapping, and Windows 11 / Linux / macOS release matrix

## Planned Quickstart (Post-Implementation)

```bash
# Run from source (requires Go 1.22+)
go run . seed
go run . serve

# Or run a standalone release binary (no Go or DB server required)
./sapling
```

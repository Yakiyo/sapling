# Sapling

Sapling lets you do the **SEED Labs 20.04 SQL Injection Attack Lab** (`Web_SQL_Injection`) with a single program. You don't need Docker, a virtual machine, Apache, PHP, or MySQL.

It contains the vulnerable employee app from the lab, a secure version of the same app to compare it with, a SQL console, and a guide for every task.

> **Only run Sapling on your own computer.** It is vulnerable on purpose. By default, other computers cannot reach it, and all employee data is fictional.

## Get started

1. Download the file for your computer from the [Releases page](https://github.com/Yakiyo/sapling/releases). If no release is listed yet, [run it from source](#run-from-source).

   | Your computer | File |
   |---|---|
   | Windows | `sapling-windows-amd64.exe` |
   | Mac with Apple Silicon (M1 or later) | `sapling-darwin-arm64` |
   | Mac with an Intel processor | `sapling-darwin-amd64` |
   | Linux | `sapling-linux-amd64` |
   | Linux on ARM | `sapling-linux-arm64` |

2. Put it in a new, empty folder. Sapling creates a `data` folder for its database in the folder you start it from.

3. Start it.

   **Windows:** double-click the file, or run it in PowerShell:

   ```powershell
   .\sapling-windows-amd64.exe
   ```

   **macOS and Linux:** open a terminal in that folder, allow the file to run, and start it (use your own file name):

   ```bash
   chmod +x sapling-linux-amd64
   ./sapling-linux-amd64
   ```

4. Open <http://127.0.0.1:8080> and choose **Start the Exercises**.

To stop Sapling, press `Ctrl+C` in its window.

### If your computer warns about the file

The downloads are not signed, so Windows and macOS do not recognize the developer. First check that your file is intact: its SHA-256 must match the line for it in `SHA256SUMS` on the Releases page.

```powershell
Get-FileHash .\sapling-windows-amd64.exe
```

```bash
shasum -a 256 sapling-darwin-arm64   # macOS
sha256sum sapling-linux-amd64        # Linux
```

If it matches:

- **Windows:** choose **More info**, then **Run anyway**.
- **macOS:** try to open it once, then go to **System Settings > Privacy & Security** and choose **Open Anyway**.

## The tasks

Every task has a guide with steps, hints, and a way to check your result at <http://127.0.0.1:8080/exercises>.

| Task | What you do |
|---|---|
| 1 | Look around the database with SQL |
| 2.1 | Log in as Admin from the web page without the password |
| 2.2 | Do the same from the command line with `curl` |
| 2.3 | Try to add a second SQL statement, and find out what stops you |
| 3.1 | Raise your own salary |
| 3.2 | Change your boss's salary |
| 3.3 | Take over your boss's account |
| 4 | Fix the login query with a prepared statement |

The page addresses are the same as in the original lab (`/unsafe_home.php`, `/unsafe_edit_backend.php`), so commands from the SEED handout work once you change the host. For example, a normal login:

```bash
curl "http://127.0.0.1:8080/unsafe_home.php?username=Alice&Password=seedalice"
```

In Windows PowerShell, type `curl.exe` instead of `curl`.

Sample accounts: `Alice` / `seedalice`, `Boby` / `seedboby`, `Admin` / `seedadmin`.

## Commands

`sapling` stands for the name of the file you downloaded.

| Command | What it does |
|---|---|
| `sapling` | Start the lab |
| `sapling reset` | Restore the original 6 employees |
| `sapling sql "SELECT * FROM credential;"` | Run one SQL statement |
| `sapling version` | Show the version |
| `sapling help` | Show all commands and options |

Options for starting the lab:

| Option | Environment variable | Meaning |
|---|---|---|
| `--port 9000` | `SAPLING_PORT` | Use another port (default 8080) |
| `--db path` | `SAPLING_DB` | Use another database file (default `./data/sapling.db`) |
| `--secure-only` | `SAPLING_SECURE_ONLY` | Turn off the vulnerable app, the SQL console, and Task 4 |
| `--host address` | `SAPLING_HOST` | Listen on another address (default `127.0.0.1`) |
| `--allow-non-localhost` | `SAPLING_ALLOW_NON_LOCALHOST` | Allow `--host` to open the lab to other computers. **Unsafe** |

`--db` also works with `reset` and `sql`.

## If something goes wrong

- **The window closes at once, or you see "failed to listen":** another program is probably using port 8080. Start Sapling from a terminal with `--port 9000` and open <http://127.0.0.1:9000>.
- **The data looks wrong, or a page shows a database error:** choose **Reset Lab DB** at the top of any page, or run `sapling reset`.
- **"NOTE: this database holds older employee records":** you updated Sapling. Run `sapling reset`.

## Run from source

You need [Go](https://go.dev/dl/) 1.23 or later.

```bash
go run .          # start the lab
go run . reset    # any command from the table above works the same way
```

Tests and builds:

```bash
go test ./...                              # everything except the finished program
go test -tags=e2e -v ./tests/...           # build the program and do every task with it
go run ./scripts/release -version v0.1.0   # build all downloads into dist/
```

To prepare a release, push a tag such as `v0.1.0`. GitHub then builds the downloads, tests each one on its own system, and creates a draft release for you to check and publish.

More documentation: [project plan](./docs/PROJECT_PLAN.md), [differences between MySQL and SQLite](./docs/COMPATIBILITY_SPEC.md), [acceptance tests](./docs/ACCEPTANCE_TESTS.md), and [test matrix and security audit](./docs/TEST_MATRIX.md).

## License

See [LICENSE](./LICENSE).

# Intentionally vulnerable target repositories for 3-way functional testing

## Purpose and status

This research note evaluates open-source intentionally vulnerable repositories and security test suites across **Python, Go, C, and C++** for running a **3-way shared-rule functional test harness (`octoscanner` vs pinned Semgrep CE 1.178.0 vs pinned OpenGrep 1.30.0)** using identical Semgrep/OpenGrep-compatible YAML rule packs.

Selection aligns with the project contracts established in:

- [Pinned Python OSS regression corpus](python-oss-test-corpus.md) (pinned revisions, retained upstream licenses, offline static scanning, and manual finding oracles)
- [Language analysis prerequisites beyond tree-sitter parsing](language-analysis-prerequisites.md) (the 16 cross-file benchmark scenarios and grammar/build caveats)
- [Define project-wide taint precision and boundaries](../../.scratch/sast-scanner/issues/06-project-wide-taint.md) (standalone metadata-driven scanning, per-language precision tiers, path-insensitive joins, container-level tracking, and mandatory `Incomplete analysis` diagnostics)
- [Set release acceptance and CLI contracts](../../.scratch/sast-scanner/issues/08-release-acceptance.md) (the 4 v1 vulnerability classes—**command injection**, **SQL injection**, **path traversal**, and **unsafe C/C++ format-string / memory-copy sinks**, plus HTML-escape context isolation—alongside offline CI and permissive fixture licensing)

This note records verified primary-source evidence and proposes a target portfolio for the 3-way harness. No repository was cloned, built, or executed, and no scanner was run against newly recommended targets yet.

## How to read this note

Each claim carries one of three labels, either by section heading or inline:

- **Observed.** Directly inspected in a primary source (GitHub repository API metadata, `LICENSE`/`COPYING` files, directory trees, and source files at pinned commits) on **2026-12-19**, or already recorded in this repository's pinned docs.
- **Inferred.** Follows logically from observed facts and our documented precision tiers, without having been tested by running the scanners yet.
- **Proposed.** A recommendation for target selection, subsetting, or 3-way harness configuration.

Anything not directly inspected is listed in [Unverified claims](#unverified-claims) and is not asserted elsewhere.

## Selection criteria (Proposed)

To serve our 3-way shared-rule harness cleanly and legally, a target repository should satisfy:

1. **Permissive license or public domain (hard gate for vendored/copied fixtures).** Verified directly from the repository's own `LICENSE`/`COPYING` file (`MIT`, `Apache-2.0`, `BSD-2-Clause`/`BSD-3-Clause`, `CC0-1.0` / US Public Domain). Unlicensed repositories are rejected (default all-rights-reserved copyright). Copyleft repositories (`GPL-3.0`) are rejected for vendored fixtures under `tests/fixtures/` and flagged even for out-of-tree scanning.
2. **Offline static scannability.** Scannable purely as source files plus plain metadata (`go.mod`, `CMakeLists.txt` / optional `compile_commands.json`, Python package layouts) with zero network access or target code execution.
3. **v1 vulnerability-class coverage.** Covers one or more of: command injection (CWE-78), SQL injection (CWE-89), path traversal (CWE-22/23/36), unsafe C/C++ format strings (CWE-134) and memory-copy/dangerous-input sinks (CWE-120/121/242/787), and HTML-escape context isolation (CWE-79).
4. **Cross-file / cross-function flows AND safe counterparts.** Provides (a) intra-function cases where all three engines should agree, (b) cross-function / cross-file flows that exercise `octoscanner`'s project-wide taint advantage over default within-function OSS Semgrep CE / OpenGrep, and (c) safe or parameterized counterparts to test false-positive resistance.

---

## Executive summary: recommended target portfolio (Proposed)

| Language | Role | Repository | Pinned Commit | Verified License | v1 Vuln Classes | Interprocedural / Cross-File | Safe Counterparts |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Python** | Primary multi-class app | [adeyosemanputra/pygoat](https://github.com/adeyosemanputra/pygoat) | `19d17cc88748` *(already pinned)* | `MIT` | CMDi, SQLi, Path Traversal, XSS | Cross-function (`mitre_lab_17_api` → `command_out`) | Minimal (pair with pinned `django/django` BSD-3-Clause fixtures) |
| **Python** | Cross-file + safe SQL companion | [anxolerd/dvpwa](https://github.com/anxolerd/dvpwa) | `4a8f4a43fafc` | `MIT` | SQLi (and template XSS) | Direct cross-file (`sqli/views.py` → `sqli/dao/student.py`) | Real parameterized cross-file DAOs (`User`, `Course`, `Review`, `Student.get`) |
| **Python** | Dynamic-dispatch limitation probe *(optional)* | [Contrast-Security-OSS/vulnpy](https://github.com/Contrast-Security-OSS/vulnpy) | `b81885e58283` | `MIT` | CMDi, SQLi, Path Traversal, XSS | Dynamic registry (`get_trigger`) — tests `Incomplete analysis` | None in trigger sinks |
| **Go** | Primary multi-class app | [Contrast-Security-OSS/go-test-bench](https://github.com/Contrast-Security-OSS/go-test-bench) *(exclude generated `cmd/go-swagger/`)* | `924457008232` | `MIT` | CMDi, SQLi, Path Traversal, XSS | Cross-package input helpers; **caveat:** struct-slice `Handler` indirection | Explicit `common.Safe` vs `common.Unsafe` in every handler |
| **Go** | Within-function 3-way smoke baseline | [TheHackerDev/damn-vulnerable-golang](https://github.com/TheHackerDev/damn-vulnerable-golang) | `fad5655a6987` | `Apache-2.0` | CMDi, SQLi, Path Traversal | None (single `main.go`) | None |
| **Go** | Multi-package safe-SQL & `vendor/`-exclusion probe | [OWASP/crAPI](https://github.com/OWASP/crAPI) (`services/community/`) | `4f7d4cb8cb65` | `Apache-2.0` | Safe parameterized SQL (GORM); BOLA/NoSQLi out of v1 | Cross-package (`controllers` → `models`) + checked-in `vendor/` | Parameterized Postgres queries (`models/user.go`) |
| **C** | Primary modern C multi-class + CWE-89 + CWE-22 | [CASTLE-Benchmark/CASTLE-Benchmark](https://github.com/CASTLE-Benchmark/CASTLE-Benchmark) (`datasets/CASTLE-C250/`) | `0f1105172d7b` | `MIT` | **All 4:** CMDi (78), SQLi (89), Path Traversal (22), Format String (134), OOB Write (787) | 26 multi-function C files across v1 CWEs (single-TU) | Explicit 6 vuln / 4 safe split per CWE + JSON ground-truth oracle |
| **C & C++** | Primary cross-file C & C++ suite (curated CWE subset) | [arichardson/juliet-test-suite-c](https://github.com/arichardson/juliet-test-suite-c) *(NIST SARD Juliet C/C++ v1.3)* | `f88433e34436` | Public Domain (`17 USC 105`) / `CC0-1.0` | CMDi (78), Path Traversal (23, 36), Format String (134), Buffer/Copy/Dangerous Fn (121, 122, 242); **no CWE-89** | Cross-file C (`51a`/`51b`), C++ virtual dispatch (`81`/`82`), C++ constructors (`83`/`84`) | Paired `bad()` + `goodG2B()` / `goodB2G()` in every test case |
| **C++** | Optional realistic single-file C++ smoke | [bkerler/exploit_me](https://github.com/bkerler/exploit_me) (`src/exploit.cpp`) | `3221bc691c11` | `MIT` | CMDi (`system`), Path Traversal (`fopen`), Format String (`printf`), Mem Copy (`strcpy`/`memcpy`) | Intra-file C++ virtual classes (`Root`/`Msg`/`Run`) | None |

> **Important Go gap (Observed + Proposed):** No permissively licensed open-source intentionally vulnerable Go repository inspected in this survey combines *direct* cross-package calls, build-constrained platform twins (`_linux.go`/`_windows.go`), structural interface dispatch, and embedded-method promotion for v1 vulnerability classes. The 3-way harness should therefore combine the OSS Go targets above with the four hand-crafted Go cross-file fixtures specified in [Language analysis prerequisites](language-analysis-prerequisites.md#go-1) and [Project-wide taint](../../.scratch/sast-scanner/issues/06-project-wide-taint.md#3-concrete-positive-and-negative-cross-file-acceptance-scenarios).

---

## Language-by-language primary-source evaluation

### 1. Python

#### 1.1 `adeyosemanputra/pygoat` — **Recommended (Primary)**

- **Observed metadata:**
  - URL: [https://github.com/adeyosemanputra/pygoat](https://github.com/adeyosemanputra/pygoat)
  - Already pinned in Octoscanner: `19d17cc8874861142b330636d068bbde54e86b85` (latest `master` observed on 2026-12-19: `2aa4cc14f251e4a780e94e200aed6b36a5b15c21`, 70 commits ahead).
  - Verified license: **`MIT`** (`LICENSE.md`: *"MIT License / Copyright (c) 2020 pygoat"*).
  - Size & layout: At `19d17cc`, 276 total files including **80 `.py` files (~142 KB)** structured as a Django project (`introduction/`, `challenge/`, `dockerized_labs/`). At `2aa4cc1`, 463 total files including **116 `.py` files (~272 KB)**.
- **Observed v1 vulnerability coverage (at pinned `19d17cc`):**
  - **Command injection (intra-function):** `introduction/views.py:415-434` (`cmd_lab`) — `request.POST.get('domain')` → `re.sub(...)` → `.format(domain)` → `subprocess.Popen(command, shell=True, ...)`. Already verified against Semgrep CE 1.178.0 and OpenGrep 1.30.0 in [python-oss-test-corpus.md](python-oss-test-corpus.md#1-pygoat-positive-cases).
  - **Command injection (cross-function):** `introduction/mitre.py:232-242` — `mitre_lab_17_api(request)` reads `ip = request.POST.get('ip')`, constructs `command = "nmap " + ip`, and invokes `command_out(command)`, which executes `subprocess.Popen(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)`.
  - **SQL injection:** `introduction/views.py:147-162` (`sql_lab`, `login.objects.raw(sql_query)`) and `introduction/views.py:855-878` (`injection_sql_lab`, `sql_lab_table.objects.raw(sql_query)`).
  - **Path traversal:** `introduction/views.py:918-927` (`ssrf_lab`, despite its route name) — `file = request.POST["blog"]` → `filename = os.path.join(dirname, file)` → `open(filename, "r")`.
  - **XSS / template context:** `introduction/views.py:93-135` (`xss_lab`, `xss_lab2`, `xss_lab3`).
- **Inferred 3-way harness value & caveats:**
  - `mitre_lab_17_api` → `command_out` cleanly differentiates `octoscanner`'s interprocedural summaries from default within-function OSS Semgrep CE / OpenGrep on real upstream Django code.
  - Caveats: PyGoat has few native safe/parameterized counterparts (pair with `anxolerd/dvpwa` and our already-pinned BSD-3-Clause `django/django` safe SQL and `html.escape` fixtures). Views use `@authentication_decorator` and `@csrf_exempt`, which under [ADR 0002](../adr/0002-standalone-tiered-project-wide-taint.md) analyze the underlying body while emitting a `Precision-tier gap` diagnostic for decorator indirection. Keep `19d17cc88748` pinned for continuity with `tests/fixtures/python/oss/manifest.json`.

#### 1.2 `anxolerd/dvpwa` — **Recommended (Cross-file SQLi + Safe-counterpart companion)**

- **Observed metadata:**
  - URL: [https://github.com/anxolerd/dvpwa](https://github.com/anxolerd/dvpwa)
  - Pinned `master` commit: `4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756`
  - Verified license: **`MIT`** (`LICENSE`: *"Copyright 2017 Oleksandr Kovalchuk / Permission is hereby granted, free of charge..."*).
  - Size & layout: 58 total files, **21 `.py` files (~20.6 KB)**, clean `aiohttp` + `aiopg` package layout (`sqli/views.py`, `sqli/dao/{student,user,course,mark,review}.py`, `sqli/utils/`, `requirements.txt`).
- **Observed v1 vulnerability coverage & cross-file flows:**
  - **Vulnerable cross-file SQL injection:** `sqli/views.py:52-57` (`students`) reads `data = await request.post()` and calls `await Student.create(conn, data['name'])`, imported from `sqli.dao.student`. In `sqli/dao/student.py:39-44`, `Student.create` interpolates `"INSERT INTO students (name) VALUES ('%(name)s')" % {'name': name}` and passes `q` to `await cur.execute(q)`.
  - **Real upstream safe cross-file SQL counterparts (false-positive resistance):**
    - `sqli/views.py:37-41` (`index`) → `sqli/dao/user.py:29-37` (`User.get_by_username`): parameterized `await cur.execute('SELECT ... WHERE username = %s', (username,))`.
    - `sqli/views.py:84-90` (`courses`) → `sqli/dao/course.py:42-49` (`Course.create`): parameterized `await cur.execute(q, {'title': title, ...})`.
    - `sqli/views.py:112-129` (`review`) → `sqli/dao/review.py:29-37` (`Review.create`): parameterized `await cur.execute(q, params)`.
    - `sqli/dao/student.py:15-22` (`Student.get`) and `sqli/dao/mark.py:19-38` (`Mark.get_for_student`, `Mark.create`): parameterized.
- **Inferred 3-way harness value & caveats:**
  - Directly tests cross-file taint propagation AND `focus-metavariable` precision on `cur.execute($QUERY, ...)` across `views.py` → `dao/*.py` (catching `Student.create` while reporting zero findings on `User.get_by_username`, `Course.create`, `Review.create`).
  - Caveats: Only covers SQLi (not command injection or path traversal); uses `async`/`await` and `@staticmethod` methods on `NamedTuple` classes.

#### 1.3 Other Python candidates evaluated

- **`Contrast-Security-OSS/vulnpy`** (`b81885e58283a3449b578d20c20557aff637e5ea`, **`MIT`**, archived; 143 total files, 95 `.py` files / ~90 KB, `pyproject.toml` + `setup.py`):
  - **Observed:** Clean trigger functions covering CMDi (`src/vulnpy/trigger/cmdi.py`: `os.system`, `subprocess.Popen(..., shell=True)`), SQLi (`sqli.py`: `sqlite3` `execute`/`executemany`/`executescript`), Path Traversal (`pt.py`: `open`, `io.open`, `tarfile.open`, `bz2.open`), and XSS (`xss.py`). **However**, framework adapters (`src/vulnpy/flask/blueprint.py:47-51`, `django/vulnerable.py`) invoke triggers dynamically via `TRIGGER_MAP = create_trigger_map()` and `trigger_func = get_trigger(name, trigger); trigger_func(user_input)`.
  - **Proposed verdict:** Do **not** use as a static cross-file taint target (because `get_trigger` is dynamic dispatch). Useful optionally as a **precision-tier diagnostic probe** verifying `octoscanner` reports `Incomplete analysis` instead of silently fabricating or dropping dynamic callees.
- **`Contrast-Security-OSS/DjanGoat`** (`082c88bfefced508ae083b92b459c808f95e905e`, **`MIT`**; 231 total files, 142 `.py` files / ~235 KB):
  - **Observed:** Django app containing `eval(classname)` (`app/views/api/mobile/views.py:16,27`), `pickle.loads` (`app/views/password_resets/views.py:84`), and `User.objects.raw(...)` (`app/views/users/views.py:74`), but lacks clean CMDi and path traversal coverage compared to PyGoat.
  - **Proposed verdict:** Lower priority than PyGoat + DVPWA.
- **`OWASP-Benchmark/BenchmarkPython`** (`f1291485808b66e20ddb6b01b10dc71b3df8c8ba`, **`GPL-3.0`**; 1,230 Flask test cases in `expectedresults-0.1.csv`: `cmdi` 13T/7F, `sqli` 5T/11F, `pathtraver` 65T/103F, `xss` 31T/58F):
  - **Observed:** Uses GPL-3.0 license headers in every test file. Sample inspection (`testcode/BenchmarkTest00099.py`, `BenchmarkTest00165.py`) shows heavy reliance on container-index tracking (`lst.append('safe'); lst.append(param); lst.pop(0); bar = lst[0]`) and `ConfigParser` key isolation.
  - **Proposed verdict:** **Reject for vendored fixtures** (GPL-3.0). Even for out-of-tree evaluation, its false-positive traps target path-sensitive and index-level collection tracking that [ADR 0002](../adr/0002-standalone-tiered-project-wide-taint.md) explicitly places out of scope for v1.
- **`we45/Vulnerable-Flask-App`** (`b6a4f97afd466e83e1f60781494252dec1c37039`):
  - **Observed:** No `LICENSE` file in repository root.
  - **Proposed verdict:** **Reject** (unlicensed).

---

### 2. Go

#### 2.1 `Contrast-Security-OSS/go-test-bench` — **Recommended (Primary multi-class Go app)**

- **Observed metadata:**
  - URL: [https://github.com/Contrast-Security-OSS/go-test-bench](https://github.com/Contrast-Security-OSS/go-test-bench)
  - Pinned `main` commit: `92445700823205281369911a72b7127f18c8c9ed` (pushed 2026-07-02)
  - Verified license: **`MIT`** (`LICENSE`: *"MIT License / Copyright (c) 2025 Contrast Security"*).
  - Size & build metadata: Valid `go.mod` (`module github.com/Contrast-Security-OSS/go-test-bench`, `go 1.16`). 162 total files, 129 `.go` files (~402 KB total); **48 hand-written `.go` files** once generated `cmd/go-swagger/restapi/operations/` (81 files) is excluded.
- **Observed v1 vulnerability coverage & safe counterparts:**
  - **Command injection:** `internal/injection/cmdi/cmd-injection.go` (`execHandler`, `execHandlerCtx`) — `case common.Unsafe` calls `args := shellArgs(in)` (`strings.Fields(in)`) → `exec.Command(args[0], args[1:]...)` and `exec.CommandContext(ctx, args[0], args[1:]...)`; `case common.Safe` fixes the binary name via `exec.Command("echo", in)` and `exec.CommandContext(ctx, "echo", in)`.
  - **SQL injection:** `internal/injection/sqli/sql-injection.go` (`sqliteInj.execHandler`) — `case common.Unsafe` constructs `query := fmt.Sprintf("SELECT '%s' as '%s'", in, "test")` → `si.db.Exec(query)`; `case common.Safe` runs parameterized `si.db.Exec("SELECT '?' as '?'", in, "test")`.
  - **Path traversal:** `internal/pathtraversal/path-traversal.go` — `os.ReadFile(payload)`, `os.Open(payload)`, `os.WriteFile`, `os.Create`, paired with `Sanitize: url.QueryEscape` via `common.GenericHandler`.
  - **XSS:** `internal/xss/xss.go` — raw HTML return vs `Sanitize: url.PathEscape`.
  - **Cross-package source helpers:** `pkg/servestd/servestd.go:106` calls `common.GetUserInput(r)` in `internal/common/input.go`, which chains through `GetParamValue`, `GetFormValue`, `GetCookieValue`, `GetHeaderValue`, and `GetPathValue`.
- **Observed caveats (critical for 3-way rule design):**
  1. **Indirect function-value registration:** `cmdi.RegisterRoutes()`, `sqli.RegisterRoutes()`, and `pathtraversal.RegisterRoutes()` store function values (`Handler: execHandler`, `Handler: sqliteInj{}.execHandler`, `VulnerableFnWrapper: osReadFile`) into a global `common.AllRoutes` slice, which `pkg/servestd/servestd.go:107` invokes via `s.Handler(mode, in, ...)`. End-to-end `http.Request` → sink propagation therefore crosses a slice of function-valued struct fields. *Proposed harness usage:* Test `internal/` packages with handler-entry parameter rules (`in`/`payload` sources) for 3-way parity on sink-focus and intra-package helper flows (`execHandler` → `shellArgs`), AND separately verify `octoscanner` emits `Incomplete analysis` at `s.Handler(...)` rather than silently fabricating callees.
  2. **Sibling `Safe`/`Unsafe` branches:** Because `case common.Safe` and `case common.Unsafe` share the same parameter `in` inside one `switch`, path-insensitive rules validate safety via **sink-argument focus** (e.g., `focus-metavariable` on `db.Exec($QUERY, ...)` query argument vs parameters, or `exec.Command($BIN, ...)` binary argument vs trailing args), not branch pruning.
  3. **Generated code:** Exclude `cmd/go-swagger/restapi/operations/` from default functional scans (or keep as a separate benchmark for generated-code handling).

#### 2.2 `TheHackerDev/damn-vulnerable-golang` — **Recommended (Direct within-function Go smoke baseline)**

- **Observed metadata:**
  - URL: [https://github.com/TheHackerDev/damn-vulnerable-golang](https://github.com/TheHackerDev/damn-vulnerable-golang)
  - Pinned `main` commit: `fad5655a69879d37010b40044a5d4f4d305ee916`
  - Verified license: **`Apache-2.0`** (`LICENSE`: *"Apache License / Version 2.0, January 2004"*).
  - Size & build metadata: Minimal (`go.mod` + 153-line `main.go`).
- **Observed v1 vulnerability coverage:**
  - **Path traversal:** `main.go:45-47` (`filePath := r.URL.Query().Get("path")` → `os.ReadFile(filePath)`).
  - **Command injection:** `main.go:61` (`exec.Command("sh", "-c", userInput)`).
  - **SQL injection:** `main.go:78-79` (`fmt.Sprintf("SELECT * FROM users WHERE username='%s' AND password='%s'", username, pass)`).
- **Proposed verdict:** Ideal zero-indirection **within-function Go parity baseline** where `octoscanner`, Semgrep CE 1.178.0, and OpenGrep 1.30.0 should produce identical findings. Caveat: single file, no cross-package flows, no safe counterparts.

#### 2.3 `OWASP/crAPI` (`services/community/`) — **Recommended (Cross-package safe-SQL & `vendor/`-exclusion target)**

- **Observed metadata:**
  - URL: [https://github.com/OWASP/crAPI](https://github.com/OWASP/crAPI)
  - Pinned `develop` commit: `4f7d4cb8cb65c94a471f1c55af6a134a15e81564`
  - Verified license: **`Apache-2.0`** (`LICENSE.md`).
  - Size & build metadata: `services/community/go.mod` + **18 non-vendor `.go` files** across `api/{auth,config,controllers,middlewares,models,responses,router,seed,utils}` **plus ~440+ vendored `.go` files checked in under `services/community/vendor/`**.
- **Observed vulnerability & safe-code profile:**
  - Primary intentional flaws in `services/community` are API-security / BOLA / MongoDB NoSQL injection (`controllers/coupon_controller.go` → `models/coupon.go:ValidateCode` with `bson.M`), which are outside the 4 v1 classes.
  - Postgres database queries in `services/community/api/models/user.go:111,120,129` use parameterized GORM `Where("email LIKE ?", email)` / `Where("user_id = ?", id)`.
- **Proposed verdict:** Valuable secondary Go target specifically for (a) **real-world default `vendor/` exclusion testing** (per [08-release-acceptance.md](../../.scratch/sast-scanner/issues/08-release-acceptance.md#1-cli-surface-path-discovery-and-exit-codes)) and (b) **cross-package safe-SQL zero-FP verification**.

#### 2.4 Rejected Go candidates (licensing and scope)

- **`0c34/govwa`** (`4058f79f31eeb4a36d8f1e64bba1f0c899646e6f`): **Rejected — unlicensed.** Observed no `LICENSE` file in repository root and no license grant in `README.md`.
- **`ShiftLeftSecurity/shiftleft-go-demo`** (`ef01ea7f647e308b2fca8cdc1fa4efec57082b77`): **Rejected — unlicensed.** Observed identical directory layout to `0c34/govwa` and no `LICENSE` file.
- **`malikashish8/vuln-go`** (`f5dffb4333eaebfd83316e654a125980262520a4`): **Rejected — unlicensed (license-file false positive caught on inspection).** Although GitHub's API reported `NOASSERTION`, inspecting `main.go:7` (`var licenseFolder string = "./licenses"`), `license.go:28-36`, and `README.md` confirmed that `licenses/apache2.txt` and `licenses/creative-commons3.txt` are dummy text fixtures served by the `/license` LFI endpoint, **not** a license governing the Go repository.
- **`Hardw01f/Vulnerability-goapp`**, **`minhthetroller/DVGA`**, **`manuelarte/gowasp`**: **Rejected — unlicensed** (no `LICENSE` file via GitHub API).
- **`OWASP/Go-SCP`** (`CC-BY-SA-4.0`): **Rejected** — documentation/secure-coding guide under a ShareAlike documentation license, not a runnable/modular vulnerable Go codebase.

---

### 3. C and C++

C and C++ are best served by pairing **two complementary primary repositories**: **CASTLE-Benchmark** (modern, macro-clean pure C covering all 4 v1 classes including CWE-89 SQLi and C-only CWE-22) and a **curated CWE/flow-variant subset of NIST SARD Juliet C/C++ v1.3** (true multi-file C linkage, C++ virtual dispatch, C++ constructors, macros/conditionals, and paired `bad`/`good` functions).

#### 3.1 `arichardson/juliet-test-suite-c` (NIST SARD Juliet C/C++ v1.3) — **Recommended (Primary cross-file C & C++ suite, curated subset)**

- **Observed metadata:**
  - URL: [https://github.com/arichardson/juliet-test-suite-c](https://github.com/arichardson/juliet-test-suite-c) (repackaging official [NIST SARD Test Suite 112](https://samate.nist.gov/SARD/test-suites/112) with CMake build files)
  - Pinned `master` commit: `f88433e3443648a17671398797a04ea1f8e1a274`
  - Verified license: **US Public Domain (`17 USC 105`) / `CC0-1.0`** (`LICENSE` verified verbatim: *"This software is not subject to copyright protection and is in the public domain... Pursuant to 17 USC 105, Juliet Test Suite for C/C++ version 1.3 is not subject to copyright protection in the United States. To the extent NIST may claim Foreign Rights... under the CC0 1.0 Public Domain License."*).
  - Size & build metadata: ~38 MB git repository containing **118 CWE directories** under `testcases/`, shared support headers in `testcasesupport/` (`std_testcase.h`, `io.c`), and `CMakeLists.txt` (which sets `-DINCLUDEMAIN`, `include_directories(testcasesupport)`, and filters Windows-only `CWE*w32*` and `CWE*wchar_t*` files).
- **Observed v1 vulnerability coverage:**
  - **Command injection (`CWE78_OS_Command_Injection`, `s01`–`s09`):** Both `.c` and `.cpp`/`.h` (e.g., `s01` has 672 `.c`, 264 `.cpp`, 48 `.h`), sinks include `system`, `popen`, `execl`.
  - **Path traversal (`CWE23_Relative_Path_Traversal` `s01`–`s05`, `CWE36_Absolute_Path_Traversal` `s01`–`s05`):** Observed `s01` in both CWEs is **100% `.cpp` + `.h`** (936 `.cpp`, 48 `.h`, 0 `.c`), sinks include `fopen`, `open`, `ifstream`.
  - **Unsafe format strings (`CWE134_Uncontrolled_Format_String`, `s01`–`s06`):** Both `.c` and `.cpp`/`.h` (`s01`: 616 `.c`, 286 `.cpp`, 44 `.h`), sinks include `printf`, `fprintf`, `snprintf`.
  - **Unsafe memory copy / dangerous functions (`CWE121_Stack_Based_Buffer_Overflow` `s01`–`s09`, `CWE122_Heap_Based_Buffer_Overflow`, `CWE242_Use_of_Inherently_Dangerous_Function`):** Both `.c` and `.cpp`/`.h` (e.g., `CWE121/s04` contains 325 `strcpy`/`memcpy`/`sprintf` files; `CWE242` contains 18 `.c` files using `gets`).
  - **Observed gap:** `CWE89_SQL_Injection` is **absent** from Juliet C/C++'s 118 CWE directories.
- **Observed cross-file C/C++ flows and safe counterparts (directly aligned with Octoscanner's precision tiers):**
  - **C cross-file external linkage (`_51a.c` → `_51b.c`):** Inspected `CWE78_OS_Command_Injection__char_environment_system_51a.c` and `_51b.c`: `51a.c` reads `GETENV("ADD")` into `data` and calls external function `CWE78_..._51b_badSink(data)` defined in `51b.c`, which executes `SYSTEM(data)`. Paired `goodG2B()` passes a fixed string to `51b_goodG2BSink(data)`.
  - **C++ cross-file virtual dispatch via base-class pointer (`_82.h`, `_82a.cpp`, `_82_bad.cpp`, `_82_goodB2G.cpp`):** Inspected `CWE134_Uncontrolled_Format_String__char_connect_socket_fprintf_82.*`: `.h` defines pure virtual `virtual void action(char * data) = 0;`; `_82_bad.cpp` overrides `action` with vulnerable `fprintf(stdout, data)`; `_82_goodB2G.cpp` overrides `action` with safe `fprintf(stdout, "%s\n", data)`. Directly matches C++ cross-file scenario #2 in [language-analysis-prerequisites.md](language-analysis-prerequisites.md#c-3).
  - **C++ constructor-as-declaration across files (`_83.h`, `_83a.cpp`, `_83_bad.cpp`, `_83_goodG2B.cpp`):** Inspected `CWE23_Relative_Path_Traversal__char_connect_socket_fopen_83.*`: `_83a.cpp` instantiates `CWE23_..._83_bad badObject(data);` on the stack, where constructor/destructor bodies live in `_83_bad.cpp` and reach `FOPEN(...)`. Directly matches C++ cross-file scenario #4 (`Widget w(tainted);`).
- **Observed caveats & Proposed subsetting strategy:**
  1. **Never scan the entire 64k+ file tree in a functional harness.** Select a pinned curated POSIX subset (`char`, non-`w32`, non-`wchar_t`) sampling flow variants `01` (intra-function 3-way parity), `51` (C cross-file external linkage), `67` (struct-field passing), `82` (C++ virtual pointer dispatch), and `83` (C++ stack constructor) across CWE-78, CWE-23, CWE-134, CWE-121, and CWE-242.
  2. **Preprocessor & macro wrappers:** Juliet guards code with `#ifdef _WIN32`, `#ifndef OMITBAD`, `#ifndef OMITGOOD`, and macro aliases (`#define SYSTEM system`, `#define GETENV getenv`, `#define FOPEN fopen`). Under [ADR 0002](../adr/0002-standalone-tiered-project-wide-taint.md), `octoscanner` expands simple object-like macros using supplied `-I testcasesupport` and `-D`/`-U` flags, whereas Semgrep CE / OpenGrep on unpreprocessed source may miss macro-aliased sinks (`SYSTEM(data)`) unless the shared rule pack also matches direct calls (`fprintf(stdout, data)` in CWE-134, `memcpy`/`strcpy` in CWE-121) or explicitly documents macro-expansion divergence as an expected `octoscanner` advantage!
  3. **Alternative mirror noted:** `ispras/juliet-dynamic` (`6b876027be4345abdad78a2db156b8040c2df39a`, `Apache-2.0`) contains the same 118 CWE directories with dynamic test harnesses, but `arichardson/juliet-test-suite-c` is preferred for preserving NIST's verbatim Public Domain / CC0-1.0 `LICENSE` and providing CMake (`compile_commands.json` compatible).

#### 3.2 `CASTLE-Benchmark/CASTLE-Benchmark` (`datasets/CASTLE-C250/`) — **Recommended (Primary modern pure-C multi-class benchmark)**

- **Observed metadata:**
  - URL: [https://github.com/CASTLE-Benchmark/CASTLE-Benchmark](https://github.com/CASTLE-Benchmark/CASTLE-Benchmark)
  - Pinned `main` commit: `0f1105172d7b7d1daec336f1803f3a2aec7bac5b` (pushed 2026-11-30)
  - Verified license: **`MIT`** (`LICENSE`: *"MIT License / Copyright (c) 2025 Richard A. Dubniczky"*).
  - Size & ground-truth metadata: **250 standalone `.c` files** under `datasets/CASTLE-C250/` across 25 CWEs (10 files per CWE: **6 vulnerable + 4 safe**), accompanied by machine-readable `datasets/CASTLE-C250.json` recording `cwe`, `vulnerable`, vulnerable `lines`, `compile` command, `nloc`, and `functions` count.
- **Observed v1 vulnerability coverage (fills BOTH Juliet gaps: CWE-89 in C and pure-C CWE-22):**
  - **CWE-78 (OS Command Injection — 6 vuln / 4 safe):** e.g., `CASTLE-78-1.c` (`fgets` → `snprintf` → `system(command)`); safe `CASTLE-78-7.c` validates digits via `isValidNumber(userInput)` and converts via `atoi(userInput)` before `snprintf(..., "%d", numFiles)`.
  - **CWE-89 (SQL Injection in C via `sqlite3` — 6 vuln / 4 safe):** e.g., `CASTLE-89-1.c` (`fgets` → `snprintf(sql, ..., "SELECT ... '%s'", id)` → `sqlite3_prepare_v2(db, sql, ...)`); safe `CASTLE-89-7.c` passes constant `"SELECT * FROM students"`.
  - **CWE-22 (Path Traversal in pure C — 6 vuln / 4 safe):** e.g., `CASTLE-22-1.c` (`argv[1]` → `snprintf` → `fopen(file_name_buffer, "r")`); safe `CASTLE-22-7.c` validates via `is_valid_path` (`realpath` + `strncmp` against `BASE_DIRECTORY`).
  - **CWE-134 (Format String — 6 vuln / 4 safe):** e.g., `CASTLE-134-1.c` (`printf(argv[1])`) vs safe `CASTLE-134-7.c` (`printf("%s", argv[1])`).
  - **CWE-787 / CWE-125 (OOB Write/Read — 6 vuln / 4 safe each):** e.g., `CASTLE-787-1.c` (`scanf("%s", reg_name)` into 12-byte stack buffer).
- **Observed interprocedural coverage & caveats:**
  - Contains **26 multi-function `.c` files** across CWE-22, CWE-78, CWE-89, CWE-134, and CWE-787 (intra-file helper functions), plus zero Juliet-style macro wrappers, making it ideal for clean 3-way comparison without preprocessor noise.
  - Caveats: Single-file C only (no C++, no multi-TU headers/external linkage). Several safe files rely on semantic guard predicates (`if (!isValidNumber(userInput)) return 1;` in `CASTLE-78-7.c`, `if (!is_valid_path(...))` in `CASTLE-22-7.c`) rather than syntactic sanitizers; under path-insensitive taint, all three scanners may flag such guard-protected sinks unless the validator/conversion (`atoi`, `realpath`) is explicitly declared as a rule sanitizer or the oracle distinguishes syntactic sanitizers from path-sensitive guards.

#### 3.3 Other C and C++ candidates evaluated

- **`bkerler/exploit_me`** (`3221bc691c110942439a35e27ebc46ceb5101223`, **`MIT`**; single file `src/exploit.cpp`, 1,540 lines):
  - **Observed:** Realistic C++ exploitation program containing `system()` (L209, L341, L358, L406, L1292), `fopen()` (L132, L1346), `printf(Password)` / `printf(arg, &flag)` (L471, L1513), `strcpy()`/`memcpy()` (many sites), and C++ virtual classes (`class Root`, `class Msg : public Root`, `class Run : public Root` at L390–406).
  - **Proposed verdict:** Optional realistic single-file C++ smoke target; no safe counterparts and no multi-file headers.
- **`stephenbradshaw/vulnserver`** (`bbfc3a995bc9b8b0d1b350990fa328d5435c67d5`, **`BSD-3-Clause`**; 2 C files: `vulnserver.c` 307 lines + `essfunc.c`):
  - **Observed:** Win32 Winsock server where `recv(Client, RecvBuf, ...)` flows into `Function1`–`Function4` → `strcpy(Buffer2S, Input)` (intra-file cross-function memory copy).
  - **Proposed verdict:** Too narrow (memory-copy only, Win32-specific APIs) compared to CASTLE + Juliet.
- **`regehr/itc-benchmarks`** (`7bfb56a941dd030e302be4cd775eddd4a4decd17`, **`BSD-2-Clause`** text in `COPYING`, Copyright 2012–2014 Toyota InfoTechnology Center, U.S.A. Inc.):
  - **Observed:** 54 defective + 53 non-defective C files (`01.w_Defects`, `02.wo_Defects`), but only **3 files** each in `03.w_Defects_Cpp` / `04.wo_Defects_Cpp` (`improper_error_handling.cpp`, `main.cpp`, `Makefile.am`). Focused on memory safety, concurrency, and numeric defects rather than injection/path-traversal/format-string taint.
  - **Proposed verdict:** Not recommended for v1 taint harness (consider post-v1 if memory-safety defect rules are added).
- **`hardik05/Damn_Vulnerable_C_Program`** (`8dcbd202887f587783952a320a2301de701be529`):
  - **Observed:** No `LICENSE` file in repository root.
  - **Proposed verdict:** **Reject** (unlicensed).

---

## Proposed 3-way harness comparison structure

To avoid apples-to-oranges comparisons between `octoscanner`, Semgrep CE 1.178.0, and OpenGrep 1.30.0 on the exact same YAML rule packs, partition harness assertions into three explicit buckets (matching [rule-compatibility-contract.md](rule-compatibility-contract.md) and [ADR 0002](../adr/0002-standalone-tiered-project-wide-taint.md)):

1. **Bucket A — Within-function parity (expect 3-way agreement):**
   - Python: `pygoat` (`cmd_lab`, `sql_lab`, `injection_sql_lab`, `ssrf_lab`), pinned `django/django` safe SQL & HTML-escape fixtures.
   - Go: `damn-vulnerable-golang` (`main.go`), `go-test-bench` (`internal/` handler-scoped rules on `Safe` vs `Unsafe` sinks).
   - C: `CASTLE-C250` single-function CWE-22/78/89/134/787 vulnerable + syntactically safe pairs (`CASTLE-89-7.c`, `CASTLE-134-7.c`).
   - C & C++: Juliet flow variant `01` on direct (non-macro-aliased) sinks (`CWE134` `fprintf`, `CWE121` `strcpy`/`memcpy`, `CWE242` `gets`).
2. **Bucket B — Project-wide / interprocedural & C/C++ macro advantage (expect `octoscanner` true positives where default within-function OSS Semgrep CE / OpenGrep miss):**
   - Python: `pygoat` `mitre_lab_17_api` → `command_out`; `dvpwa` `sqli/views.py` → `sqli/dao/student.py:Student.create` (with zero findings on `User.get_by_username`, `Course.create`, `Review.create`).
   - Go: `crAPI/services/community` safe-SQL zero-FP + `vendor/` exclusion, paired with Octoscanner's 4 hand-crafted Go cross-file precision-tier fixtures.
   - C: `CASTLE-C250` 26 multi-function v1-CWE files; Juliet `_51a.c` → `_51b.c` (external linkage + `#define SYSTEM`/`GETENV` macro expansion).
   - C++: Juliet `_82` (cross-file virtual dispatch via base-class pointer, `bad` vs `goodB2G`) and `_83` (cross-file stack constructor declaration `Class obj(data);`).
3. **Bucket C — Mandatory `Incomplete analysis` honesty probes:**
   - Python: `vulnpy` dynamic `get_trigger` dispatch; `pygoat` custom view decorators.
   - Go: `go-test-bench` `s.Handler(...)` indirect slice-of-struct function-value dispatch.
   - C / C++: Juliet multi-branch `#ifdef`s when defines are omitted.

---

## Unverified claims

- **Actual 3-way scanner outputs on newly recommended repos.** Neither `octoscanner` (implementation pending) nor Semgrep CE 1.178.0 / OpenGrep 1.30.0 was executed against `dvpwa`, `go-test-bench`, `damn-vulnerable-golang`, `crAPI`, `CASTLE-Benchmark`, or `juliet-test-suite-c`. Only the 9-file Python OSS corpus (`pygoat` + `django`) has observed Semgrep/OpenGrep runs recorded in [python-oss-test-corpus.md](python-oss-test-corpus.md#provenance-and-observed-reference-results).
- **Exact total file count across all 118 Juliet CWE directories.** Individual `s01`/`s04` subdirectories were counted via the GitHub contents API; the full-repository file count across all 118 directories was not recursively enumerated due to GitHub tree-API truncation on multi-ten-thousand-file trees.
- **Exact LOC counts for every repository.** Byte sizes and file counts were observed from GitHub git trees, and line counts were verified for individually inspected source files, but aggregate LOC across entire repositories was not computed via a local clone.
- **Every individual file in `CASTLE-C250` beyond the inspected samples.** CWE counts (`6 vuln / 4 safe` per CWE) and multi-function counts (`26` across v1 CWEs) were observed directly from `datasets/CASTLE-C250.json`; only representative vulnerable and safe files per CWE (`-1.c` and `-7.c`) were read line-by-line.
- **Whether `arichardson/juliet-test-suite-c`'s `CMakeLists.txt` configures cleanly on Linux without edits.** Only lines 1–60 of `CMakeLists.txt` were inspected; no build or `cmake -DCMAKE_EXPORT_COMPILE_COMMANDS=ON` run was executed (consistent with our offline/no-execution policy).
- **Existence of newer commits or additional permissively licensed Go vulnerable apps outside GitHub's top search results.** Search coverage reflects GitHub API queries and primary repo inspections executed on 2026-12-19.

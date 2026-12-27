# Octoscanner in a CI job

## Run it

```sh
sha256sum -c SHA256SUMS
tar xzf octoscanner-0.1.0-x86_64-unknown-linux-gnu.tar.gz
scanner=$PWD/octoscanner-0.1.0-x86_64-unknown-linux-gnu/octoscanner

status=0
"$scanner" scan --rules rules/ --jobs 2 --format json --output /var/tmp/report.json . || status=$?
case $status in
0) echo "no findings" ;;
1) echo "findings"; exit 1 ;;
3) echo "no findings, but not everything was analysed" ;; # see "Exit code 3"
*) echo "the scan failed with status $status"; exit 1 ;;
esac
```

- The binary needs Linux on x86_64 with glibc 2.34 or newer (Debian 12, Ubuntu 22.04). It **does
  not start on Alpine or Debian 11**; build it from source there.
- You bring the rules, and check their license. A rule that cannot be loaded stops the scan;
  `octoscanner validate-rules --rules rules/` tells you beforehand.
- `--jobs` is one per CPU if you leave it out. Fewer workers need less memory.
- Give `--output` a file **on a disk**: `/tmp` is often in memory, which counts against the job.
  Send a large report to a file and not to standard output, where the whole report is held in
  memory first (a SARIF report of 1.5 GiB: 2.5 GiB of memory on standard output, 0.6 to a file).

## Exit codes

| Code | Meaning | The job should |
|---|---|---|
| 0 | No finding, and nothing hit a limit or an error | pass |
| 1 | Findings. The analysis may also be incomplete | fail, or as your policy says |
| 2 | The command, a rule or the configuration is wrong, or the report was not written | fail |
| 3 | No finding, but something was not analysed | not call it clean |
| 137 | The scanner was killed, most often for memory. There is no report | fail, and get more memory |

A memory kill is not a finding: no new report is written (an older one at the same path stays),
and the CI system usually names the reason (`OOMKilled`).

### Exit code 3

A limit was hit, a file has a syntax error or cannot be read, or time ran out. The report says
which and how often, and `--verbose-incomplete` shows where:

```sh
python3 -c 'import json; print(json.load(open("/var/tmp/report.json"))["completeness"]["summary"]["degradation"])'
```

**If your gate must not miss a flaw, fail the job on 3**; if the scan only advises, let it pass
and print the counts. Expect 3 on large projects and C or C++ code: all four projects below hit
limits, and Redis had about 1,500 syntax errors, nearly all in its copy of jemalloc, whose headers
are written when it is built. You can raise a limit (`scan --help`) or leave a
file out (`--exclude`), which also leaves it unchecked. Exit code 1 can be incomplete too: see
`completeness.has_degradation`.

`--strict-complete` also gives 3 for the routine gaps, such as a call whose target is only known
at run time. Real projects nearly always have some.

## How much memory

**Plan for the scan to use at most 80 percent of the memory the job really has.** The need
depends on the rules and the code more than on the size of the project. The table is for
[ci-guide-rules.yaml](ci-guide-rules.yaml), which takes many sources; "group peak" is what the job
held, in MiB. It is from octoscanner 0.1.0 (767c27c) on 12 CPUs (`default` is 12 workers), the
worst peak of 3 runs, on django 5.1.15, prometheus v0.308.0, redis 7.4.1 and ccache v4.11.3. The
times are from a busy machine; do not plan with them.

| sources | files | binary | jobs | format | result | group peak | anon (sampled) | file (sampled) | process peak | report | time s | findings | degradations |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| /var/tmp/ci-guide/django | 2791 | target/release/octoscanner | 1 | json | exit 1 | 253 | 251 | 0 | 263 | 18.8 | 5.2 | 19 | 53 |
| /var/tmp/ci-guide/django | 2791 | target/release/octoscanner | default | json | exit 1 | 346 | 343 | 0 | 354 | 18.8 | 1.8 | 19 | 53 |
| /var/tmp/ci-guide/prometheus | 607 | target/release/octoscanner | 1 | json | exit 1 | 187 | 185 | 0 | 196 | 4.3 | 6.3 | 332 | 655 |
| /var/tmp/ci-guide/prometheus | 607 | target/release/octoscanner | default | json | exit 1 | 228 | 226 | 0 | 237 | 4.3 | 5.3 | 332 | 655 |
| /var/tmp/ci-guide/redis | 719 | target/release/octoscanner | 1 | json | exit 1 | 1038 | 1035 | 0 | 1048 | 13.6 | 105.7 | 1534 | 3885 |
| /var/tmp/ci-guide/redis | 719 | target/release/octoscanner | default | json | exit 1 | 1183 | 1180 | 0 | 1193 | 13.6 | 65.8 | 1534 | 3885 |
| /var/tmp/ci-guide/ccache | 214 | target/release/octoscanner | 1 | json | exit 1 | 58 | 57 | 0 | 70 | 1.4 | 2.8 | 8 | 758 |
| /var/tmp/ci-guide/ccache | 214 | target/release/octoscanner | default | json | exit 1 | 159 | 156 | 0 | 168 | 1.4 | 1.1 | 8 | 758 |

One command fills the table again, from the root of this repository:

```sh
for p in django/django:5.1.15 prometheus/prometheus:v0.308.0 redis/redis:7.4.1 ccache/ccache:v4.11.3; do
  git -c advice.detachedHead=false clone -q --depth 1 --branch "${p#*:}" "https://github.com/${p%:*}.git" "/var/tmp/ci-guide/$(basename "${p%:*}")"
done
python3 scripts/run_ci_trial.py /var/tmp/ci-guide/django /var/tmp/ci-guide/prometheus /var/tmp/ci-guide/redis \
  /var/tmp/ci-guide/ccache --rules docs/ci-guide-rules.yaml --binary target/release/octoscanner --jobs 1,default
```

**Measure your own project** before you set the limit of its job, with your rules:

```sh
python3 scripts/run_ci_trial.py /path/to/project --rules /path/to/rules \
  --binary /path/to/octoscanner --jobs 1,default
```

Add `--memory-max 1G` to see whether a scan fits into a limit. The numbers of the whole group
need Linux 5.19 and systemd 253 with a user session, which many CI runners lack; run it on your
own machine then.

## Build it from source

You need Rust 1.90 or newer, a C compiler and `make`. In a checkout of the source:

```sh
cargo build --release --locked -p octo-cli    # the binary is target/release/octoscanner
```

On Alpine, first `apk add build-base cargo`. On Debian 11, build in the official image
`rust:1-bullseye`, which has all of this; the system's own mirrors no longer give a compiler.

The build needs more memory than most scans. Peak of the whole build from an empty `target/`,
with the crates already downloaded, on 12 CPUs:

| `CARGO_BUILD_JOBS` | 1 | 2 | not set (12) |
|---|---|---|---|
| peak, MiB | 1,201 | 1,216 | 1,866 |

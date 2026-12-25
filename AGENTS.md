# AGENTS.md

Notes for AI coding agents working in this repository. The rules the code is reviewed
against are in [CONTRIBUTING.md](CONTRIBUTING.md): read it first and follow it. This file
adds what an agent tends to trip over here.

## The project

EdgeRush is a Kubernetes-native API gateway in Rust, not released yet: the operator runs
control planes and data planes in a cluster, which serve its Ingresses and Gateway API
objects; a data plane also runs from a YAML file; rate limiting and authentication run.
[README.md](README.md) has what works, how to build (BoringSSL needs cmake and libclang,
and NASM on Windows) and the layout of the crates.

## Before calling a change done

- `./check.sh` passes. Judge it by its exit status: a build that fails runs no tests, and
  output with no complaints in it is also what a run that never happened looks like.
- Each new test fails when the change is reverted or broken; a test that passes either way
  does not test it.
- No test was weakened, skipped or deleted to get there.

## Easy to get wrong here

- `fuzz/` is a package outside the workspace, so workspace commands do not reach it.
  Format it with `cargo fmt --manifest-path fuzz/Cargo.toml`; `check.sh` checks that it is.
- `vendor/quiche` and `vendor/h2` are patched copies of third-party crates; each has a
  `VENDORED.md` saying what is changed and why. Leave them alone unless the task is about
  them.
- The files under `crates/proxy/tests/corpus/` and `fuzz/seeds/` are wire bytes: a CRLF
  there is the case under test. Never normalise their line endings.
- The code cites design documents ("03 §6", "15 §3") that are not in this repository. If
  you cannot read one, do not guess what it says; ask.
- The pure crates (`router`, `config`, `filters`, `ratelimit`, `cluster`,
  `cluster-asynchronous`, `cluster-synchronous`, `cluster-modes`, `cluster-sim`, `rules`, `translate`, `planes`) do no I/O: clocks, sockets and randomness are passed in.
- `schema/config.schema.json` is made from the config model's types and their rustdoc. A
  change to either changes it: write it again with
  `EDGERUSH_WRITE_SCHEMA=1 cargo test -p edgerush --test schema` and commit it with the
  change. The rustdoc is what users read there. A limit on one field goes in a `schemars`
  attribute beside it (`range`, `length`, `regex`), taken from the constant the compiler
  checks where there is one, not into the prose; a rule across fields goes in the prose.
- No new dependency without an issue that agreed it.
- On Windows, run the proxy with `--workers 1`: workers share a port, which Windows cannot
  do.

## Commits

One logical change per commit, with its tests and docs. Commit and push only when the
person you are working for asks. Credit yourself with a `Co-Authored-By:` trailer.

Commits on `main` are signed (CONTRIBUTING.md). Where their git signs commits, leave it
on: never pass `--no-gpg-sign` or set `commit.gpgsign=false`, and if signing fails, stop
and say so instead of committing unsigned.

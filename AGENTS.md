# Working in this repository

These rules apply to agents and humans alike. Where they cover a topic, they
take precedence over user-level or global agent instructions on that topic.
User-level rules about machine resources, file access and the location of
worktrees still apply.

## Project

ch4 is a DNS client tool in the spirit of dig: it sends queries with
[rsdns](https://github.com/r-bk/rsdns) and prints the responses.

| Path                                    | What                                               |
| --------------------------------------- | -------------------------------------------------- |
| `src/`                                  | the tool                                           |
| `src/fmt/`                              | the output: zone, `+short`, `+rust`, `--save`      |
| `templates/`, `build.rs`                | the code of `main`, generated at build             |
| `tighterror.kdl`                        | the errors, generated at build                     |
| `dep/rsdns`                             | rsdns as a submodule                               |
| `tests/dig/`                            | the comparison of the output with dig's            |
| `.github/workflows/ci.yml`              | the CI, on every pull request and on `main`        |
| `.github/workflows/ci-custom-rsdns.yml` | the CI against `dep/rsdns`, on `*_custom` branches |
| `deny.toml`                             | dependency policy, checked by cargo-deny           |
| `CHANGELOG.md`                          | what each release changes, for users               |
| `docs/`                                 | the docs for users that the README links to        |

## Checks

The CI runs on every pull request. Before pushing, run at least:

- `cargo +nightly fmt -- --check --config imports_granularity=Crate`
- `cargo clippy --all-targets`, and the same with `--features socket2`,
  with `--no-default-features --features net-std` and with
  `--no-default-features --features net-smol`, with no warnings
- `cargo test`, with the same four feature sets
- `tests/dig/compare.sh target/debug/ch4` after `cargo build`, which needs
  Docker: it serves records of every type with BIND and compares the
  output of ch4 with dig's

A build has exactly one of the `net-*` features. The CI builds, runs and
tests each of them on Linux and Windows, on stable, beta and the
oldest supported Rust, runs cargo-deny, and compares the output with
dig's on Linux.

## Code

- Format with the rustfmt defaults, except for imports. Imports from the same
  crate are merged into one `use` item, as rustfmt merges them with
  `imports_granularity = "Crate"`
  ([option](https://github.com/rust-lang/rustfmt/blob/main/Configurations.md#imports_granularity)).
  The option is unstable, so only nightly rustfmt applies it: run
  `cargo +nightly fmt -- --config imports_granularity=Crate`. The CI checks
  it.
- Declare no items inside macro calls such as `cfg_if!`: rustfmt does not
  format them. Use `#[cfg]` attributes instead. The templates are the
  exception, since `quote!` builds the generated code.
- Add no comments, with four exceptions:
  - Doc comments on the fields of `Args` in `src/args.rs`: clap prints them
    as the help of the options.
  - Tests: every test case says what it exercises and what it simulates,
    and the steps inside it say what each one does.
  - `// SAFETY:` on every unsafe block.
  - The `# Safety` section of every `unsafe fn`.
- ASCII only, in code, docs and commit messages. Write non-ASCII test data as
  `\u{..}` escapes or as byte strings.
- Printing a response never panics, whatever bytes arrive: the bytes come
  from the network, and a malformed message is an error.
- Print what a server sent escaped, never as it is, so that a server cannot
  send terminal control sequences. rsdns escapes names; `src/fmt/rdata.rs`
  escapes the text in record data.
- Print as dig does: the same layout, the same record data and the same
  escapes. Compare new output with dig's. When ch4 starts to print the
  data of a type, add the type to `printed` in `tests/dig/compare.sh`.
- A change that adds or removes an option, or changes what one does, updates
  `docs/OPTIONS.md` too, with the RFC that the option follows, if any.
- `build.rs` generates `main` from `templates/`, once async and once sync.
  Edit the template, never the generated code.
- `build.rs` generates the errors from `tighterror.kdl` with
  [tighterror](https://docs.rs/tighterror). Every category and error sets its
  `num`, which `explicit-layout` checks. A new error takes a `num` above
  every number used so far in its category, a new category one above every
  category number, and the number of a removed one is never reused.
- The oldest supported Rust is the `rust-version` in `Cargo.toml`, and the CI
  builds and tests on it. Use no language or library feature newer than it.
  Raising it is a commit of its own, with a changelog entry.

## rsdns

- ch4 depends on an rsdns release from crates.io. An upgrade moves
  `dep/rsdns` to the same release, in the same commit.
- To build against unreleased rsdns code, move `dep/rsdns` to it and push a
  branch whose name ends in `_custom`: `ci-custom-rsdns.yml` then builds
  with `dep/rsdns` instead of the release.

## Unsafe code

- Unsafe code is kept only where an operating system API needs it, such as
  reading the DNS servers of Windows in `src/win.rs`.
- Every unsafe block comes with a `// SAFETY:` comment that says why the
  code is sound. `Cargo.toml` denies the clippy lint
  `undocumented_unsafe_blocks`, which checks this. `src/win.rs` builds only
  on Windows, so only the Windows jobs of the CI check its unsafe blocks.
- Every `unsafe fn` has a `# Safety` section in its doc comment that lists
  what the caller must guarantee.

## Workflow

- Every change goes through a pull request. Nothing is pushed to `main`
  directly.
- Work on a branch named `<author>-<topic>`, for example `rbk-agents-md`, in
  a worktree of its own. Leave the primary checkout alone.
- Open pull requests as drafts. One logical step per pull request, and every
  code change in a commit of its own.
- A step that needs an unmerged pull request is stacked on it with
  `gh stack`.
- Review your own pull request when you open it, and fold the fixes into the
  commits before asking anyone else to review. An agent leaves the review to
  a sub-agent that gets only the pull request number or branch name and
  reviews the change against these rules.
- Only the maintainer decides when a pull request is merged. Agents never
  merge on their own.
- Pull requests land by rebase only: `gh pr merge -r`, or
  `gh stack merge --rebase` for a stack.
- A fix belongs in the commit that introduced the problem. Fold it in with
  `git commit --fixup=<commit>` and
  `GIT_SEQUENCE_EDITOR=: git rebase -i --autosquash <base>`, then bring that
  commit's message up to date. Never add a repair commit on top.

## Commit messages

### Title

The title is `topic: subject`.

- **topic** is the module or area the commit is mainly about, lowercase:

  | Topic                         | Covers                                   |
  | ----------------------------- | ---------------------------------------- |
  | `args`, `fmt`, `fmt/zone`,... | the module of that name under `src/`     |
  | `ch4`                         | a change across the modules of `src/`    |
  | `build`                       | `build.rs` and `templates/`              |
  | `errors`                      | `src/errors.rs` and `tighterror.kdl`     |
  | `dep`                         | the `dep/rsdns` submodule alone          |
  | `cargo`                       | manifests, `Cargo.lock` and dependencies |
  | `deny`                        | `deny.toml`                              |
  | `tests`                       | `tests/`                                 |
  | `ci`                          | `.github/workflows/`                     |
  | `github`                      | other GitHub settings in `.github/`      |
  | `readme`                      | `README.md`                              |
  | `docs`                        | `docs/`                                  |
  | `changelog`                   | `CHANGELOG.md`                           |
  | `agents`                      | `AGENTS.md`                              |

- A commit that changes no behaviour adds `coding:` as a second topic:
  `fmt: coding: extract the escape of a byte`. Use it for extracting
  functions, removing duplication, adding constants, reformatting, silencing
  a lint, and never for a commit that changes what the code does.
- A commit that only adds or changes tests starts its subject with `test`:
  `fmt/zone: test the width of the name column`. Never mark it `coding:`.
- The subject starts lowercase, is in the imperative mood, and is one plain
  phrase with no commas and no final period. A comma means a detail crept
  in; move it to the body.
- Say what the edit does, with the ordinary verb for it: add, remove,
  rename, extract, replace, move, accept, reject. Avoid verbs that describe
  the code rather than the edit, such as improve, enhance or refactor.

### Body

- Keep the message minimal: write the shortest message that answers what
  the diff leaves unanswered, without trading clarity for brevity.
- Explain why the change is made, in as few words as possible. A one-sentence
  body is complete.
- Explain how only when a reader would question the chosen way, and name the
  constraint behind it.
- Use the imperative mood for what the change does. A sentence that states a
  reason may be indicative.
- Describe the earlier state in the past: "Until now ch4 printed ...", never
  in the present tense.
- State every change of behaviour that a user can see: an option, the
  output, the exit status.
- Justify every new dependency.
- Mention a commit hash only when it is on `main`. Branch hashes change on
  rebase.
- No trailers that credit tools or agents, such as Co-Authored-By.

## Pull requests

- A single-commit pull request takes its title and description from the
  commit: `gh pr create -f`.
- Any other pull request has a title like a commit subject, without a topic
  and starting with a capital letter, and a short cover letter: what the pull
  request does and why, in the voice of a commit message.
- No generated-by footers.
- Reference a pull request in another repository as `owner/repo#N`, such as
  `r-bk/rsdns#53`.

## Changelog

- `CHANGELOG.md` follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
  and tells the users of ch4 what each release changes. Write for them: name
  the option and the output they see, and leave out how the change is made.
- An entry goes under `## [Unreleased]` and never names a version. The
  `[Unreleased]` link at the bottom compares the last release with `HEAD`.
- Recording entries and sealing a version are two commits:
  `changelog: record <what changed>` and `changelog: seal <version>`. The
  commit that seals a version renames `## [Unreleased]` to the version and
  the day the release lands, and turns the `[Unreleased]` link into the
  link of the version.
- A release is an annotated tag named `v<version>`, such as `v0.21.0`, on
  the commit that bumps the version in `Cargo.toml`. Its message is the tag
  name, a blank line, and one line per change. The maintainer publishes the
  crate.

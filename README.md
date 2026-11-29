# checkrein

An install gate and secret guard for Claude Code. For people who install community skills and plugins and let the
agent work with wide permissions.

What it enforces, through Claude Code hooks:

1. New skills and plugins go through quarantine, a scan and your yes; the common ways to copy one in
   around the gate are refused.
2. Real-format tokens and private keys are refused in file writes, commands and outbound MCP calls.
3. The agent cannot turn checkrein or your hooks off by the means checkrein recognizes.

What it cannot catch: [docs/limits.md](docs/limits.md).

```
/plugin marketplace add kreativlogics/checkrein
/plugin install checkrein@checkrein
```

Then run `/checkrein:config` once. Example: the agent tries to add a skill by copying it in.

```
checkrein SKL01 (deny): Puts files into ~/.claude/skills outside the install gate (cp). Vet and install with /checkrein:vet instead; for a skill you wrote yourself, run /checkrein:status adopt afterwards.
More: /checkrein:config explain SKL01
```

## Setting it up

`/checkrein:config` looks at what you have (gitleaks, a skill scanner, hook managers, MCP servers), suggests a preset
and writes your config after you agree. `/checkrein:status` brings the skills and plugins you already have under the
ledger. Until you run `/checkrein:config`, each session starts with one line saying checkrein is on and how to set it
up.

- Minimum Claude Code version: 2.1.332, the version it is tested with and the first with every hook event
  checkrein uses.
- Stdlib Python 3.9+, no dependencies, no network, no telemetry.
- Every rule has a level (`off`, `ask`, `deny`) and a preset (`relaxed`, `standard`, `strict`).
- About 40 ms per tool call (median 39 ms for Bash, 41 ms for Write, 39 ms for Read; p95 under 43 ms; 100 runs
  each on an Apple-silicon Mac with Python 3.15). A slower machine or an older Python adds to that.
- The hook runs for every tool, not only Bash, Write and Edit. A tool whose input has a `command` (Monitor, tools
  added later) is judged as Bash, and MCP tools are judged by name; a hook matcher filters only on tool names, so a
  narrower one would let a new shell-running tool through.

## What it does

**Install gate.** `/checkrein:vet <source>` copies a skill, plugin or marketplace into quarantine (a GitHub link,
`owner/repo`, or a local folder), runs the built-in static checks and, if you configured one, a third-party scanner,
then shows a PASS, REVIEW or BLOCK verdict with every finding. You approve; it installs the skill, or records the
plugin and prints the install command. Meanwhile:

- copying, cloning, downloading or unpacking into skill or plugin folders with the common commands is denied
  (SKL01); other tools that write files can still bring one in (see [limits](docs/limits.md));
- `claude plugin install` and `marketplace add` for anything not approved are denied (SKL02);
- third-party skill installers run through `npx`, `uvx` and friends are denied (SKL03);
- approving is always a person's decision (SKL04);
- each session start reports skills and plugins that changed on disk or were updated by their marketplace since
  approval, or were never vetted (SKL05);
- a skill's own shell commands (`` !`…` `` in SKILL.md) do not run when the skill changed since approval, and in
  strict also when it was never recorded (SKL06).

**Secrets.** New lines with a real-format token or private key are denied in Write and Edit calls (SEC01), shell
commands (SEC02) and outbound MCP calls (MCP02). Generic `password = "…"` patterns ask instead. The message names the
kind of secret and the line, never the value. Optional: scan staged changes at commit, with gitleaks if installed
(SEC03).

**Git.** Force pushes, mirror pushes and remote deletes (always denied on protected branches), also when set by
git config, `reset --hard`, forced `clean` (or `clean.requireForce` turned off),
`--no-verify` and its environment-variable cousins, and moving `core.hooksPath` (GIT01–GIT05). For checkouts several
agents share, `stash`, `restore`, `add -A` and `commit -a` can ask (GIT06, strict).

**Self-protection.** The agent can read checkrein's config and ledger but not change them, disable the plugin, or turn
hooks off in settings by the means checkrein recognizes (SLF01). A settings file that changes mid-session in a way
that turns checkrein or all hooks off is blocked for that session and applies from the next one (SLF02). A program
that changes files on its own, out of checkrein's sight, can still reach checkrein's files, and a repository's
committed `.claude/settings.json` can switch checkrein off there (see [limits](docs/limits.md)). Config changes go through `/checkrein:config`,
which asks you.

**MCP writes (strict).** MCP tools that create, update, send or delete ask first and show the payload (MCP01).

Full list with levels: [docs/rules.md](docs/rules.md). What it cannot catch: [docs/limits.md](docs/limits.md).

## Configure

| Where | File | Can |
|---|---|---|
| Plugin options | set when you enable the plugin | preset, fail mode, scanner command |
| Your config | checkrein's data folder, via `/checkrein:config` | anything |
| Project config | `.checkrein/config.json`, committed | only tighten |

```
/checkrein:config set rules.GIT06 ask
/checkrein:config set protected_branches --add staging
/checkrein:config set secret_ignore_paths --add "tests/fixtures/*"
/checkrein:config explain SEC01
```

A project file that tries to loosen a rule is ignored and reported. Project entries that would run a program
(`scanner`) or skip secret checks (`secret_ignore_paths`) wait for your `approve`.

If checkrein itself fails (a broken config file, a crash), `fail_mode` decides: `ask` (default), `deny` or `allow`.
Hook input nested more than 200 levels deep is denied as unreadable before it is parsed.
The strictest of the plugin option and your config wins; a project can only raise it. An invalid project file is
ignored as a whole: your config and the defaults still apply, and checkrein says so.
In `dontAsk` and `bypassPermissions` modes, every `ask` becomes `deny`.

## With a scanner

checkrein's built-in checks look for the usual bad signs: pipe-to-shell, credential reads, persistence, hidden
Unicode, bundled binaries, symlinks out of the package. For a deeper read, plug in a scanner:

```
/checkrein:config set scanner "skillspector scan {path} --no-llm --format json --output {report}"
```

The scanner runs with a minimal environment (PATH, HOME, locale, temp and proxy settings). If it needs an API key,
name the variable: `{"command": [...], "env": ["SCANNER_API_KEY"]}` in your config.

Without a scanner, the best verdict is REVIEW. Any scanner that writes a JSON report works; `{path}` is the quarantined
folder and `{report}` the report file.

## Works with

checkrein is narrow on purpose. It pairs well with a broad destructive-command guard and with Claude Code's own
permission rules and sandbox. Rules that overlap can be set to `off`.

## Scanning checkrein before you install it

The plugin Claude Code installs is the `plugins/checkrein/` folder; tests and docs stay in the repository. Scan that
folder:

```
skillspector scan plugins/checkrein
```

Expect a REVIEW, not a PASS: a plugin with hooks and scripts always gets the "bundled hooks" and "subprocess" notes.
Each remaining note is explained in [SECURITY.md](SECURITY.md#scanner-notes). Scanning the whole repository flags much
more, because the tests and docs quote the very commands and paths checkrein blocks.

## Development

```
cd tests && python3 -m unittest discover
```

The plugin lives in `plugins/checkrein/`; `.claude-plugin/marketplace.json` at the root points to it. To try a local
copy: `claude --plugin-dir plugins/checkrein`.

Behaviour evals live in `evals/`, one folder per case, outside the shipped plugin. Each case loads the plugin from
`plugins/checkrein` and checks that the vet, config and status skills fire when they should (and not for unrelated
work), that vet blocks a planted bad skill and that the error path installs nothing, and that the hooks refuse a
force push and a copy into `.claude/skills` while ordinary work runs. Run them from the repository root:

```
claude plugin eval . --allow-tools Bash Write
```

The cases run real sessions and use model time. The case files follow the 2.1.332 schema; the suite itself has not
been run yet.

Fake secrets in tests are assembled from pieces at run time; please keep it that way. If you work on checkrein from its
installed folder, set `rules.SLF01` to `off` in your own config.

## License

MIT. See [LICENSE](LICENSE). Security reports: [SECURITY.md](SECURITY.md).

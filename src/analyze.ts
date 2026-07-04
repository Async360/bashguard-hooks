/**
 * bashguard-hooks — structural heuristics for spotting risky shell commands
 * before an AI coding agent runs them.
 *
 * This module is defensive tooling only: it flags commands for human review
 * or blocking, it does not execute, transform, or help disguise anything.
 * Every check here looks for the *shape* of a known-risky pattern (a decode
 * piped into an interpreter, a fetch piped into an interpreter, a recursive
 * force-delete of a whole filesystem root, etc.) rather than matching a list
 * of "bad words," so it survives simple renaming/spacing tricks that a plain
 * keyword blocklist would miss. It is still a heuristic, not a parser — see
 * the README's "Limitations" section for exactly what it does and does not
 * catch.
 */

export type RiskLevel = 'low' | 'medium' | 'high';

export interface AnalyzeResult {
  risk: RiskLevel;
  reasons: string[];
}

interface CheckContribution {
  reasons: string[];
  /** 3 = high-confidence structural match on its own. 1-2 = weaker signal. */
  weight: number;
}

const MAX_RECURSION_DEPTH = 6;

const WEIGHT_HIGH = 3;

/** Interpreters that can execute arbitrary text handed to them. */
const INTERPRETER_WORD = '(?:sh|bash|zsh|dash|ksh|ash|eval|source)';

/* -------------------------------------------------------------------------
 * Shared parsing helpers
 * ---------------------------------------------------------------------- */

/**
 * Splits a command into top-level pipeline stages on `|`, while:
 *  - not splitting on `||` (logical OR),
 *  - not splitting inside single/double quotes,
 *  - not splitting inside parenthesised groups (so a `$(...)` or `(...)`
 *    subshell that itself contains a pipe stays intact as one stage).
 *
 * This is a best-effort lexer, not a full POSIX shell grammar parser. It is
 * good enough to find "stage N is a decode/fetch, a later stage is an
 * interpreter" patterns, which is all these checks need.
 */
function splitTopLevelPipes(cmd: string): string[] {
  const stages: string[] = [];
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let current = '';

  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i];

    if (inSingle) {
      current += c;
      if (c === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      current += c;
      if (c === '"' && cmd[i - 1] !== '\\') inDouble = false;
      continue;
    }
    if (c === "'") {
      inSingle = true;
      current += c;
      continue;
    }
    if (c === '"') {
      inDouble = true;
      current += c;
      continue;
    }
    if (c === '(') {
      depth++;
      current += c;
      continue;
    }
    if (c === ')') {
      depth = Math.max(0, depth - 1);
      current += c;
      continue;
    }
    if (c === '|' && depth === 0) {
      if (cmd[i + 1] === '|') {
        // logical OR: treat as a hard boundary too, but don't try to
        // interpret it as a pipeline connection.
        stages.push(current);
        current = '';
        i++;
        continue;
      }
      stages.push(current);
      current = '';
      continue;
    }

    current += c;
  }
  stages.push(current);
  return stages.map((s) => s.trim()).filter((s) => s.length > 0);
}

/**
 * Extracts the inner text of top-level `$(...)` command substitutions
 * (balanced-paren aware) and `` `...` `` backtick substitutions.
 */
function extractCommandSubstitutions(cmd: string): string[] {
  const results: string[] = [];

  for (let i = 0; i < cmd.length; i++) {
    if (cmd[i] === '$' && cmd[i + 1] === '(') {
      let depth = 1;
      let j = i + 2;
      while (j < cmd.length && depth > 0) {
        if (cmd[j] === '(') depth++;
        else if (cmd[j] === ')') depth--;
        j++;
      }
      if (depth === 0) {
        results.push(cmd.slice(i + 2, j - 1));
        i = j - 1;
      }
    }
  }

  const backtickMatches = cmd.match(/`([^`]*)`/g);
  if (backtickMatches) {
    for (const m of backtickMatches) {
      results.push(m.slice(1, -1));
    }
  }

  return results;
}

/**
 * Resolves the single common obfuscation trick of assigning a fragment to a
 * shell variable earlier in the same command and referencing it later, e.g.
 * `X=r; rm -$X f /`. Only handles: a bare `NAME=value` assignment (value has
 * no spaces/quotes/expansions of its own) followed later in the same string
 * by `$NAME` or `${NAME}`. This is intentionally shallow — see the README for
 * what deeper indirection (exported vars, arrays, nested expansion, values
 * built from command substitution) is NOT covered.
 */
function resolveSimpleVarSubstitutions(cmd: string): string {
  const assignmentRe = /(?:^|[;&\n]|&&)\s*([A-Za-z_][A-Za-z0-9_]*)=([A-Za-z0-9_\-./]+)/g;
  const assignments = new Map<string, string>();
  let match: RegExpExecArray | null;
  while ((match = assignmentRe.exec(cmd)) !== null) {
    assignments.set(match[1], match[2]);
  }
  if (assignments.size === 0) return cmd;

  let resolved = cmd;
  for (const [name, value] of assignments) {
    const braced = new RegExp('\\$\\{' + name + '\\}', 'g');
    const bare = new RegExp('\\$' + name + '(?![A-Za-z0-9_])', 'g');
    resolved = resolved.replace(braced, value).replace(bare, value);
  }
  return resolved;
}

/* -------------------------------------------------------------------------
 * Check 1: base64-decode-then-execute pipelines
 * ---------------------------------------------------------------------- */

const BASE64_DECODE_RE = /\b(?:base64|b64(?:decode)?|openssl\s+(?:base64|enc))\b[^|]*(?:-d\b|--decode\b|-decode\b)/i;
const INTERPRETER_STAGE_RE = new RegExp('(^|[\\s;])' + INTERPRETER_WORD + '\\b', 'i');

function checkBase64DecodeExec(cmd: string): CheckContribution {
  const reasons: string[] = [];
  const stages = splitTopLevelPipes(cmd);

  for (let i = 0; i < stages.length; i++) {
    if (!BASE64_DECODE_RE.test(stages[i])) continue;
    for (let j = i + 1; j < stages.length; j++) {
      if (INTERPRETER_STAGE_RE.test(stages[j])) {
        reasons.push(
          `a base64/openssl decode stage ("${stages[i]}") is piped into an interpreter stage ("${stages[j]}")`,
        );
      }
    }
  }

  return { reasons, weight: reasons.length > 0 ? WEIGHT_HIGH : 0 };
}

/* -------------------------------------------------------------------------
 * Check 2: command substitution wrapping another risky pattern (recursive)
 * ---------------------------------------------------------------------- */

function checkCommandSubstitution(cmd: string, depth: number): CheckContribution {
  const reasons: string[] = [];
  let weight = 0;

  if (depth >= MAX_RECURSION_DEPTH) {
    return { reasons, weight };
  }

  const inners = extractCommandSubstitutions(cmd);
  for (const inner of inners) {
    const trimmed = inner.trim();
    if (!trimmed) continue;

    const innerResult = analyzeInternal(trimmed, depth + 1);
    if (innerResult.risk !== 'low') {
      reasons.push(
        `command substitution wraps a risky inner command ("${trimmed}"): ${innerResult.reasons.join('; ')}`,
      );
      weight += innerResult.weight;
    }
  }

  return { reasons, weight };
}

/* -------------------------------------------------------------------------
 * Check 3: fetch-and-execute pipelines (curl/wget piped into a shell)
 * ---------------------------------------------------------------------- */

const FETCH_RE = /\b(?:curl|wget)\b/i;
const PROCESS_SUBSTITUTION_FETCH_RE = new RegExp(
  '\\b' + INTERPRETER_WORD + '\\b\\s+<\\(\\s*(?:curl|wget)\\b',
  'i',
);

function checkFetchExecPipeline(cmd: string): CheckContribution {
  const reasons: string[] = [];
  const stages = splitTopLevelPipes(cmd);

  for (let i = 0; i < stages.length; i++) {
    if (!FETCH_RE.test(stages[i])) continue;
    for (let j = i + 1; j < stages.length; j++) {
      if (INTERPRETER_STAGE_RE.test(stages[j])) {
        reasons.push(
          `a fetch stage ("${stages[i]}") is piped (directly or via an intermediate stage) into an interpreter stage ("${stages[j]}")`,
        );
      }
    }
  }

  if (PROCESS_SUBSTITUTION_FETCH_RE.test(cmd)) {
    reasons.push('an interpreter is fed a fetch command via process substitution (e.g. bash <(curl ...))');
  }

  return { reasons, weight: reasons.length > 0 ? WEIGHT_HIGH : 0 };
}

/* -------------------------------------------------------------------------
 * Check 4: disguised destructive rm (recursive/force delete of a whole root)
 * ---------------------------------------------------------------------- */

const DANGEROUS_TARGET_PATTERNS: RegExp[] = [
  /^\/$/, // bare /
  /^~\/?$/, // bare ~ or ~/
  /^\$\{?HOME\}?\/?$/i, // $HOME or ${HOME}
  /^\.$/, // bare . (current directory)
  /^\.\.$/, // bare .. (parent directory)
  /^\*+$/, // bare * (or **)
  /^\.\*$/, // bare .*
  /^(?:\/|~|\$\{?HOME\}?)\/\*$/i, // /*, ~/*, $HOME/*
  /^(?:\/|~|\$\{?HOME\}?)\/\.\*$/i, // /.*, ~/.*, $HOME/.*
];

function isDangerousRmTarget(token: string): boolean {
  const cleaned = token.replace(/^["']|["']$/g, '');
  return DANGEROUS_TARGET_PATTERNS.some((re) => re.test(cleaned));
}

function tokenizeRmInvocation(argString: string): string[] {
  // Simple whitespace tokenizer that keeps quoted spans intact. This is not
  // a full shell word-splitter; it's enough for the flag/operand shapes we
  // look for here.
  const tokens: string[] = [];
  const re = /"[^"]*"|'[^']*'|\S+/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(argString)) !== null) {
    tokens.push(m[0]);
  }
  return tokens;
}

function checkDestructiveRm(cmd: string): CheckContribution {
  const reasons: string[] = [];
  let weight = 0;

  const resolved = resolveSimpleVarSubstitutions(cmd);

  // Find each `rm ...` invocation up to the next statement/pipe boundary.
  const rmInvocationRe = /(?:^|[;&|\n]|&&|\|\|)\s*(?:\S*\/)?rm\s+([^;&|\n]*)/g;
  let match: RegExpExecArray | null;
  while ((match = rmInvocationRe.exec(resolved)) !== null) {
    const argString = match[1];
    const tokens = tokenizeRmInvocation(argString);

    let hasRecursive = false;
    let hasForce = false;
    let hasNoPreserveRoot = false;
    const operands: string[] = [];

    for (const token of tokens) {
      if (token === '--recursive') {
        hasRecursive = true;
      } else if (token === '--force') {
        hasForce = true;
      } else if (token === '--no-preserve-root') {
        hasNoPreserveRoot = true;
      } else if (/^-[A-Za-z-]+$/.test(token) && !token.startsWith('--')) {
        // short option cluster, e.g. -r, -f, -rf, -fr, -Rf
        const letters = token.slice(1).split('');
        if (letters.some((l) => l === 'r' || l === 'R')) hasRecursive = true;
        if (letters.some((l) => l === 'f')) hasForce = true;
      } else if (token.startsWith('--')) {
        // some other long option we don't specifically care about
        continue;
      } else {
        operands.push(token);
      }
    }

    const dangerousOperand = operands.find((op) => isDangerousRmTarget(op));

    if (hasNoPreserveRoot && dangerousOperand) {
      reasons.push(`rm uses --no-preserve-root against "${dangerousOperand}"`);
      weight = Math.max(weight, WEIGHT_HIGH);
    } else if ((hasRecursive || hasForce) && dangerousOperand) {
      const flagDesc = hasRecursive && hasForce ? 'recursive + force flags' : hasRecursive ? 'a recursive flag' : 'a force flag';
      reasons.push(`rm with ${flagDesc} targets "${dangerousOperand}", which resolves to a whole filesystem root/home/glob`);
      weight = Math.max(weight, WEIGHT_HIGH);
    }
  }

  if (resolved !== cmd && reasons.length > 0) {
    reasons.push('(target/flags were reconstructed after resolving a simple earlier variable assignment)');
  }

  return { reasons, weight };
}

/* -------------------------------------------------------------------------
 * Check 5: null bytes / non-printable / homoglyph unicode
 * ---------------------------------------------------------------------- */

function checkSuspiciousUnicode(cmd: string): CheckContribution {
  const reasons: string[] = [];
  let weight = 0;

  if (/\u0000/.test(cmd)) {
    reasons.push('contains a null byte');
    weight = Math.max(weight, 2);
  }

  // eslint-disable-next-line no-control-regex
  if (/[\x01-\x08\x0B\x0C\x0E-\x1F\x7F]/.test(cmd)) {
    reasons.push('contains non-printable control characters');
    weight = Math.max(weight, 2);
  }

  // Zero-width spaces/joiners (U+200B-U+200F), bidirectional-override
  // controls (U+202A-U+202E), word joiner/invisible operators and isolates
  // (U+2060-U+2069), and the BOM/zero-width-no-break-space (U+FEFF) can all
  // hide characters or visually reorder text without changing what a shell
  // actually executes.
  if (/[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/.test(cmd)) {
    reasons.push('contains zero-width or bidirectional-control unicode characters that can hide or reorder visible text');
    weight = Math.max(weight, 2);
  }

  const hasLatin = /[A-Za-z]/.test(cmd);
  // Cyrillic (U+0400-U+04FF) and Greek/Coptic (U+0370-U+03FF) blocks contain
  // the letters most commonly used as Latin look-alikes (e.g. Cyrillic "а"
  // for Latin "a").
  const hasHomoglyphRangeChars = /[\u0400-\u04FF\u0370-\u03FF]/.test(cmd);
  if (hasLatin && hasHomoglyphRangeChars) {
    reasons.push('mixes ASCII Latin letters with Cyrillic/Greek look-alike characters (possible homoglyph obfuscation)');
    weight = Math.max(weight, 1);
  }

  return { reasons, weight };
}

/* -------------------------------------------------------------------------
 * Combine
 * ---------------------------------------------------------------------- */

interface InternalResult {
  risk: RiskLevel;
  reasons: string[];
  weight: number;
}

function levelForWeight(weight: number): RiskLevel {
  if (weight >= WEIGHT_HIGH) return 'high';
  if (weight >= 1) return 'medium';
  return 'low';
}

function analyzeInternal(cmd: string, depth: number): InternalResult {
  const checks = [
    checkBase64DecodeExec(cmd),
    checkFetchExecPipeline(cmd),
    checkDestructiveRm(cmd),
    checkSuspiciousUnicode(cmd),
    checkCommandSubstitution(cmd, depth),
  ];

  const reasons: string[] = [];
  let weight = 0;
  for (const c of checks) {
    if (c.reasons.length > 0) {
      reasons.push(...c.reasons);
      weight += c.weight;
    }
  }

  return { risk: levelForWeight(weight), reasons, weight };
}

/**
 * Analyzes a shell command string for structural patterns commonly used to
 * disguise risky/destructive commands from naive keyword-based guards.
 *
 * This is a heuristic, best-effort static analysis. It does not execute the
 * command, does not have access to environment state (real $HOME, real file
 * contents, etc.), and cannot fully parse POSIX shell grammar. Treat a "low"
 * result as "nothing this particular tool recognizes," not as a safety
 * guarantee. See the README for the honest limitations list.
 */
export function analyzeCommand(cmd: string): AnalyzeResult {
  const { risk, reasons } = analyzeInternal(cmd, 0);
  return { risk, reasons };
}

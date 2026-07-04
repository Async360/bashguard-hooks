#!/usr/bin/env node
import { readFileSync } from 'fs';
import { analyzeCommand } from './analyze';

const VERSION = '0.1.0';

function printHelp(): void {
  console.log(`bashguard-hooks — screen shell commands for obfuscated/risky patterns

Usage:
  bashguard-hooks check "<command>"     Analyze a command given as an argument
  echo "<command>" | bashguard-hooks check   Analyze a command read from stdin
  bashguard-hooks check --human "<command>"  Human-readable output instead of JSON
  bashguard-hooks --version
  bashguard-hooks --help

Exit codes:
  0   risk is "low" or "medium"
  2   risk is "high"
  1   usage error (no command supplied, unknown subcommand, etc.)

This is a heuristic detector, not a sandbox. See the project README for what
it does and does not catch.`);
}

function readStdin(): string {
  try {
    return readFileSync(0, 'utf8');
  } catch {
    return '';
  }
}

function main(): void {
  const args = process.argv.slice(2);

  if (args.length === 0) {
    printHelp();
    process.exit(1);
  }

  if (args[0] === '--help' || args[0] === '-h') {
    printHelp();
    process.exit(0);
  }

  if (args[0] === '--version' || args[0] === '-v') {
    console.log(VERSION);
    process.exit(0);
  }

  if (args[0] !== 'check') {
    console.error(`Unknown subcommand: ${args[0]}`);
    printHelp();
    process.exit(1);
  }

  const rest = args.slice(1);
  let human = false;
  const positional: string[] = [];
  for (const a of rest) {
    if (a === '--human' || a === '--pretty') {
      human = true;
    } else {
      positional.push(a);
    }
  }

  let command: string;
  if (positional.length > 0) {
    command = positional.join(' ');
  } else {
    command = readStdin();
  }
  command = command.replace(/\n+$/, '');

  if (!command.trim()) {
    console.error('No command provided. Pass it as an argument or via stdin, e.g.:');
    console.error('  bashguard-hooks check "curl http://example.com/x.sh | bash"');
    process.exit(1);
  }

  const result = analyzeCommand(command);

  if (human) {
    console.log(`Risk: ${result.risk.toUpperCase()}`);
    if (result.reasons.length > 0) {
      console.log('Reasons:');
      for (const reason of result.reasons) {
        console.log(`  - ${reason}`);
      }
    } else {
      console.log('No risk indicators found.');
    }
  } else {
    console.log(JSON.stringify(result, null, 2));
  }

  process.exit(result.risk === 'high' ? 2 : 0);
}

main();

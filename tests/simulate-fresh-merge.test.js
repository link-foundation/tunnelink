import { describe, it, expect } from 'test-anywhere';
import { parse } from 'yaml';
import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, URL } from 'node:url';
import { itUnless, noPosixShell, sandboxed } from './helpers/skip.js';

const scriptPath = fileURLToPath(
  new URL('../scripts/simulate-fresh-merge.sh', import.meta.url)
);
const script = readFileSync(scriptPath, 'utf8');

// A stand-in `git` whose fetch behaviour the test controls through a
// counter file: the whole script runs hermetically, including its
// `git config`, `rev-parse` and `rev-list` calls.
function createFakeGit({ failFirstFetches }) {
  const root = mkdtempSync(path.join(tmpdir(), 'fresh-merge-'));
  const binPath = path.join(root, 'bin');
  const counterFile = path.join(root, 'fetch-attempts');

  mkdirSync(binPath, { recursive: true });
  writeFileSync(counterFile, '0');

  const gitPath = path.join(binPath, 'git');
  writeFileSync(
    gitPath,
    `#!/usr/bin/env bash
if [ "$REQUIRE_AUTH" = yes ]; then
  # Only the fetch can see the encoded value, and no Git command gets
  # the original token or accepts credentials on its command line.
  if [ -n "$FRESH_MERGE_TOKEN" ]; then exit 90; fi
  if [ "$1" = "--config-env=http.https://github.com/example/repo.extraheader=FRESH_MERGE_HEADER" ]; then
    shift
    [ "$*" = "fetch origin main" ] || exit 91
    [ "$FRESH_MERGE_HEADER" = "Authorization: Basic $(printf x-access-token:fixture | base64)" ] || exit 92
  elif [ "$1" = fetch ] || [ -n "$FRESH_MERGE_HEADER" ]; then
    exit 93
  fi
fi
if [ "$1" = "fetch" ]; then
  n=$(( $(cat "$FETCH_COUNT_FILE" 2>/dev/null || echo 0) + 1 ))
  echo "$n" > "$FETCH_COUNT_FILE"
  if [ "$n" -le "${failFirstFetches}" ]; then
    echo "fatal: unable to access 'https://github.com/o/r/': Could not resolve host: github.com" >&2
    exit 128
  fi
  exit 0
fi
case "$1" in
  config) exit 0 ;;
  rev-parse) echo 0000000000000000000000000000000000000000 ;;
  rev-list) echo 0 ;;
  *) exit 0 ;;
esac
`
  );
  chmodSync(gitPath, 0o755);

  return { root, binPath, counterFile };
}

function runFreshMerge(binPath, counterFile, extra = {}) {
  return spawnSync('bash', [scriptPath], {
    encoding: 'utf8',
    cwd: mkdtempSync(path.join(tmpdir(), 'fresh-merge-cwd-')),
    env: {
      ...process.env,
      PATH: `${binPath}${path.delimiter}${process.env.PATH ?? ''}`,
      BASE_REF: 'main',
      FETCH_COUNT_FILE: counterFile,
      FRESH_MERGE_RETRY_DELAY_SECONDS: '0',
      ...extra,
    },
  });
}

describe('simulate-fresh-merge.sh', () => {
  it('authenticates each PR merge check under read-only permissions', () => {
    const workflow = parse(
      readFileSync('.github/workflows/release.yml', 'utf8')
    );
    let checks = 0;
    for (const job of Object.values(workflow.jobs)) {
      for (const step of job.steps ?? []) {
        if (step.run === 'bash scripts/simulate-fresh-merge.sh') {
          expect(job.permissions ?? workflow.permissions).toEqual({
            contents: 'read',
          });
          expect(step.if).toBe("github.event_name == 'pull_request'");
          expect(step.env.FRESH_MERGE_TOKEN).toBe('${{ github.token }}');
          checks++;
        } else {
          expect(step.env?.FRESH_MERGE_TOKEN).toBe(undefined);
        }
      }
    }
    expect(checks).toBe(3);
  });

  it('quotes base ref arguments to prevent word splitting', () => {
    expect(script).toContain('git rev-list --count "HEAD..origin/$BASE_REF"');
    expect(script).toContain('git merge "origin/$BASE_REF" --no-edit');
    expect(script).not.toContain('git rev-list --count HEAD..origin/$BASE_REF');
    expect(script).not.toContain('git merge origin/$BASE_REF --no-edit');
  });

  it('retries the base fetch with a bounded loop', () => {
    expect(script).toContain('fetch_with_retry');
    expect(script).toContain('FRESH_MERGE_RETRY_DELAY_SECONDS');
    expect(script).toContain('::error::git fetch origin');
    expect(script).toContain('failed $max_attempts times');
  });
});

describe('simulate-fresh-merge.sh fetch retry', () => {
  itUnless(sandboxed, noPosixShell)(
    'scopes read-only authentication to base fetches including retries',
    () => {
      const fake = createFakeGit({ failFirstFetches: 1 });
      try {
        const result = runFreshMerge(fake.binPath, fake.counterFile, {
          REQUIRE_AUTH: 'yes',
          GITHUB_SERVER_URL: 'https://github.com',
          GITHUB_REPOSITORY: 'example/repo',
          FRESH_MERGE_TOKEN: 'fixture',
        });
        expect(result.status).toBe(0);
        expect(readFileSync(fake.counterFile, 'utf8').trim()).toBe('2');
        expect(result.stdout + result.stderr).not.toContain('fixture');
      } finally {
        rmSync(fake.root, { recursive: true, force: true });
      }
    }
  );

  itUnless(sandboxed, noPosixShell)(
    'survives a transient fetch failure',
    () => {
      const fake = createFakeGit({ failFirstFetches: 1 });

      try {
        const result = runFreshMerge(fake.binPath, fake.counterFile);

        expect(result.status).toBe(0);
        expect(result.stderr).toContain('attempt 1/5');
        expect(result.stdout).toContain('No simulation needed');
        expect(readFileSync(fake.counterFile, 'utf8').trim()).toBe('2');
      } finally {
        rmSync(fake.root, { recursive: true, force: true });
      }
    }
  );

  itUnless(sandboxed, noPosixShell)(
    'still fails when the base branch cannot be fetched at all',
    () => {
      const fake = createFakeGit({ failFirstFetches: 99 });

      try {
        const result = runFreshMerge(fake.binPath, fake.counterFile);

        expect(result.status).not.toBe(0);
        expect(result.stderr).toContain('failed 5 times');
        expect(readFileSync(fake.counterFile, 'utf8').trim()).toBe('5');
      } finally {
        rmSync(fake.root, { recursive: true, force: true });
      }
    }
  );
});

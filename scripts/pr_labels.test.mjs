import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const workflow = readFileSync(new URL('../.github/workflows/pr-labels.yaml', import.meta.url), 'utf8');
const script = workflow.split('          script: |\n')[1]
  .split('\n').map(line => line.replace(/^            /, '')).join('\n');
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const run = new AsyncFunction('github', 'context', script);

async function classify(title, { branch = 'patch-1', labels = [], action = 'synchronize' } = {}) {
  const added = [];
  const github = { rest: {
    pulls: { get: async request => {
      assert.equal(request.pull_number, 53);
      return { data: { number: 53, title, head: { ref: branch }, labels: labels.map(name => ({ name })) } };
    } },
    issues: { addLabels: async request => {
      assert.equal(request.issue_number, 53);
      added.push(...request.labels);
    } },
  } };
  await run(github, {
    repo: { owner: 'vulngraph', repo: 'vulngraph' }, issue: { number: 53 },
    payload: { action, pull_request: { title: 'stale payload must not be used' } },
  });
  return added;
}

test('fork labeling never executes PR code or interpolates PR text', () => {
  assert.match(workflow, /pull_request_target:/);
  assert.match(workflow, /branches: \[main\]/);
  assert.match(workflow, /if: github.repository == 'vulngraph\/vulngraph'/);
  assert.doesNotMatch(workflow, /actions\/checkout|\brun:|\bsecrets\./);
  assert.doesNotMatch(script, /\$\{\{/);
  assert.match(workflow, /permissions: \{\}/);
  assert.match(workflow, /permissions:\n      contents: read\n      pull-requests: write\n    steps:/);
  assert.match(workflow, /sync-labels: false/);
  for (const action of workflow.matchAll(/uses: (\S+)/g)) {
    assert.match(action[1], /@[0-9a-f]{40}$/);
  }
});

test('current Kubernetes PR gets a bug label and initial triage', async () => {
  assert.deepEqual(await classify('Fix Kubernetes inventory sync for empty lists', { action: 'opened' }),
    ['bug', 'needs-triage']);
});

test('title wins over branch and existing maintainer classification wins over both', async () => {
  assert.deepEqual(await classify('perf: reduce queries', { branch: 'fix/query' }), ['performance']);
  assert.deepEqual(await classify('fix: query plan', { labels: ['performance', 'area/storage'] }), []);
});

test('branch fallback and recognized types', async () => {
  assert.deepEqual(await classify('Handle empty lists', { branch: 'fix/kubernetes-empty-list' }), ['bug']);
  for (const [title, expected] of [
    ['feat(api): add filter', 'enhancement'], ['docs: explain setup', 'documentation'],
    ['build(deps): bump SDK', 'dependencies'], ['chore: label PRs', 'maintenance'],
  ]) {
    assert.deepEqual(await classify(title), [expected]);
  }
});

test('unrecognized or hostile input stays data and does not invent a type', async () => {
  assert.deepEqual(await classify('Handle a response', { action: 'opened' }), ['needs-triage']);
  assert.deepEqual(await classify('fixation on naming'), []);
  assert.deepEqual(await classify('`process.exit(1)`; ${throw new Error()}'), []);
});

test('pushes and reopen events do not restore completed triage', async () => {
  for (const action of ['synchronize', 'edited', 'reopened', 'ready_for_review']) {
    assert.deepEqual(await classify('fix: empty list', { action, labels: ['bug'] }), []);
  }
  assert.deepEqual(await classify('fix: empty list', { action: 'opened', labels: ['bug', 'needs-triage'] }), []);
});

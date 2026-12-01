import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const workflow = readFileSync(new URL('../.github/workflows/pr-labels.yaml', import.meta.url), 'utf8');
const scripts = [...workflow.matchAll(/          script: \|\n((?:            .*\n|\n)*)/g)]
  .map(match => match[1].split('\n').map(line => line.replace(/^            /, '')).join('\n'));
assert.equal(scripts.length, 2);
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const select = new AsyncFunction('github', 'context', scripts[0]);
const run = new AsyncFunction('github', 'context', 'process', scripts[1]);
const repo = { owner: 'vulngraph', repo: 'vulngraph' };

async function classify(title, {
  branch = 'patch-1', labels = [], triaged = true, historyError,
  state = 'open', base = 'main',
} = {}) {
  const added = [];
  const github = {
    rest: {
      pulls: { get: async request => {
        assert.equal(request.pull_number, 53);
        return { data: { number: 53, title, state, base: { ref: base },
          head: { ref: branch }, labels: labels.map(name => ({ name })) } };
      } },
      issues: {
        listEvents: 'events',
        addLabels: async request => {
          assert.equal(request.issue_number, 53);
          added.push(...request.labels);
        },
      },
    },
    paginate: async (route, request) => {
      assert.equal(route, 'events');
      assert.equal(request.issue_number, 53);
      assert.equal(request.per_page, 100);
      if (historyError) throw historyError;
      return triaged ? [{ event: 'unlabeled', label: { name: 'needs-triage' } }] : [];
    },
  };
  await run(github, { repo }, { env: { PR_NUMBERS: '53' } });
  return added;
}

async function selected(inputs, prs, pullRequest) {
  const github = {
    rest: { pulls: {
      list: 'pulls',
      get: async request => ({ data: prs.find(pr => pr.number === request.pull_number) }),
    } },
    paginate: async (route, request) => {
      assert.equal(route, 'pulls');
      assert.deepEqual(request, { ...repo, state: 'open', base: 'main', per_page: 100 });
      return prs;
    },
  };
  return select(github, { repo, payload: { inputs, pull_request: pullRequest } });
}

const pr = (number, state = 'open', base = 'main') => ({ number, state, base: { ref: base } });

test('only the trusted main-branch workflow can write labels, and it never runs PR code', () => {
  assert.match(workflow, /  schedule:/);
  assert.match(workflow, /  workflow_dispatch:/);
  // pull_request_target runs this file from main with a write token. The
  // checkout/run/secrets/interpolation bans below are what keep that safe.
  assert.match(workflow, /^  pull_request_target:.*\n    types: \[[a-z_, ]+\]\n    branches: \[main\]\n/m);
  assert.doesNotMatch(workflow, /^  (pull_request|workflow_run|issue_comment):/m);
  assert.doesNotMatch(workflow, /\$\{\{\s*github\.event\.pull_request\.(?!number\b)/);
  assert.match(workflow, /if: github.repository == 'vulngraph\/vulngraph' && github.ref == 'refs\/heads\/main'/);
  assert.doesNotMatch(workflow, /actions\/checkout|\brun:|\bsecrets\./);
  for (const script of scripts) assert.doesNotMatch(script, /\$\{\{/);
  assert.match(workflow, /permissions: \{\}/);
  assert.match(workflow, /permissions:\n      contents: read\n      pull-requests: write\n    steps:/);
  assert.match(workflow, /sync-labels: false/);
  for (const action of workflow.matchAll(/uses: (\S+)/g)) {
    assert.match(action[1], /@[0-9a-f]{40}$/);
  }
});

test('scheduled selection paginates and filters open PRs targeting main', async () => {
  assert.equal(await selected(undefined, [pr(53), pr(54), pr(55, 'closed'), pr(56, 'open', 'release')]), '53\n54');
  assert.equal(await selected(undefined, []), '');
});

test('a PR event selects only that PR, and only while open and targeting main', async () => {
  assert.equal(await selected(undefined, [pr(53), pr(54)], { number: 54 }), '54');
  assert.equal(await selected(undefined, [pr(54, 'closed')], { number: 54 }), '');
  assert.equal(await selected(undefined, [pr(54, 'open', 'release')], { number: 54 }), '');
});

test('manual selection is scoped to one open PR targeting main', async () => {
  assert.equal(await selected({ pr_number: '53' }, [pr(53)]), '53');
  assert.equal(await selected({ pr_number: '53' }, [pr(53, 'closed')]), '');
  assert.equal(await selected({ pr_number: '53' }, [pr(53, 'open', 'release')]), '');
  assert.equal(await selected({ pr_number: '0' }, [pr(53), pr(54)]), '53\n54');
});

test('invalid manual numbers fail before accessing the API', async () => {
  for (const pr_number of ['-1', '1.5', 'NaN', '53; process.exit(1)', '9007199254740992']) {
    await assert.rejects(selected({ pr_number }, []), /positive integer/);
  }
});

test('Kubernetes contribution gets a bug label and initial triage', async () => {
  assert.deepEqual(await classify('Fix Kubernetes inventory sync for empty lists', { triaged: false }),
    ['bug', 'needs-triage']);
});

test('title wins over branch and maintainer classification wins over both', async () => {
  assert.deepEqual(await classify('perf: reduce queries', { branch: 'fix/query' }), ['performance']);
  assert.deepEqual(await classify('fix: query plan', { labels: ['performance', 'area/storage'] }), []);
});

test('branch fallback and recognized types', async () => {
  assert.deepEqual(await classify('Handle empty lists', { branch: 'fix/kubernetes-empty-list' }), ['bug']);
  for (const [title, expected] of [
    ['feat(api): add filter', 'enhancement'], ['docs: explain setup', 'documentation'],
    ['build(deps): bump SDK', 'dependencies'], ['chore: label PRs', 'maintenance'],
  ]) assert.deepEqual(await classify(title), [expected]);
});

test('unrecognized or hostile input stays data and does not invent a type', async () => {
  assert.deepEqual(await classify('Handle a response', { triaged: false }), ['needs-triage']);
  assert.deepEqual(await classify('fixation on naming'), []);
  assert.deepEqual(await classify('`process.exit(1)`; ${throw new Error()}'), []);
});

test('repeated sweeps preserve completed and outstanding triage', async () => {
  assert.deepEqual(await classify('fix: empty list', { labels: ['bug'] }), []);
  assert.deepEqual(await classify('fix: empty list', { labels: ['bug', 'needs-triage'], triaged: false }), []);
});

test('history lookup failure cannot be mistaken for first triage', async () => {
  await assert.rejects(classify('fix: empty list', { historyError: new Error('history unavailable') }),
    /history unavailable/);
});

test('PRs closed or retargeted since selection are skipped', async () => {
  assert.deepEqual(await classify('fix: empty list', { state: 'closed', triaged: false }), []);
  assert.deepEqual(await classify('fix: empty list', { base: 'release', triaged: false }), []);
});

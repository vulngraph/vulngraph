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

async function selected(inputs, prs, { run, headFilter, eventName = inputs ? 'workflow_dispatch' : 'schedule' } = {}) {
  const github = {
    rest: { pulls: {
      list: 'pulls',
      get: async request => ({ data: prs.find(pr => pr.number === request.pull_number) }),
    } },
    paginate: async (route, request) => {
      assert.equal(route, 'pulls');
      assert.deepEqual(request, { ...repo, state: 'open', base: 'main', per_page: 100,
        ...(headFilter ? { head: headFilter } : {}) });
      return prs;
    },
  };
  return select(github, { repo, eventName, payload: { inputs, workflow_run: run } });
}

const pr = (number, state = 'open', base = 'main') => ({ number, state, base: { ref: base } });

test('only the trusted main-branch workflow can write labels, and it never runs PR code', () => {
  assert.match(workflow, /  schedule:/);
  assert.match(workflow, /  workflow_dispatch:/);
  assert.match(workflow, /^  workflow_run:.*\n    workflows: \[CI\]\n    types: \[requested\]\n/m);
  assert.doesNotMatch(workflow, /^  (pull_request|pull_request_target|issue_comment):/m);
  assert.match(workflow, /github.repository == 'vulngraph\/vulngraph' && github.ref == 'refs\/heads\/main'/);
  assert.match(workflow, /github.event_name != 'workflow_run' \|\| github.event.workflow_run.event == 'pull_request'/);
  assert.doesNotMatch(workflow, /actions\/checkout|actions\/download-artifact|actions\/cache|\brun:|\bsecrets\./);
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

const ci = {
  event: 'pull_request', path: '.github/workflows/ci.yaml', head_branch: 'fix/labels', head_sha: 'abc',
  head_repository: { id: 8, owner: { login: 'contributor' } }, pull_requests: [],
};
const fromCI = (run, prs, headFilter = 'contributor:fix/labels') =>
  selected(undefined, prs, { run, headFilter, eventName: 'workflow_run' });

test('CI requests match the current fork repository, branch and SHA even without PR associations', async () => {
  const match = { ...pr(53), head: { repo: { id: 8 }, ref: 'fix/labels', sha: 'abc' } };
  const prs = [
    { ...match, head: { ...match.head, repo: { id: 9 } } },
    { ...match, head: { ...match.head, repo: null } },
    { ...match, head: { ...match.head, ref: 'other' } },
    { ...match, head: { ...match.head, sha: 'superseded' } },
    { ...match, state: 'closed' },
    { ...match, base: { ref: 'release' } },
    match,
  ];
  assert.equal(await fromCI(ci, prs), '53');
  assert.equal(await fromCI({ ...ci, pull_requests: [{ number: 42 }] }, [match]), '53');
  assert.equal(await fromCI(ci, []), '');
});

test('pushes to main, merge groups, other workflow paths, and incomplete CI metadata select nothing', async () => {
  for (const run of [undefined, { ...ci, event: 'push' }, { ...ci, event: 'merge_group' },
    { ...ci, path: '.github/workflows/other.yaml' }, { ...ci, head_repository: null },
    { ...ci, head_sha: '' }, { ...ci, head_branch: '' }]) {
    assert.equal(await fromCI(run, [pr(53)]), '');
  }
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

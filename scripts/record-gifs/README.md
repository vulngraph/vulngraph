# Recording the README GIF

`hero.mjs` drives a running Vulngraph in headless Chromium and writes
`docs/images/hero-dark.gif`. On the bundled demo estate it:

1. asks "Ask in plain English" which repositories ship code to internet-exposed
   workloads, opens the generated Cypher, and shows the result fullscreen: the
   `acme-corp/ai-gateway` repository deploys the `ai-gateway` ECS service, which
   is exposed to the internet; it opens the service's card;
2. asks a second question and highlights the attack path from the internet
   through the exposed web server and its role to the administrator role that
   role can escalate to;
3. opens the exposed server's card;
4. clicks "Ask AI about this node" and shows the assistant's answer.

The repository link is the demo's `deploys_to` edge (the service is named after
the repository, a name-only match), and the exposure is its `exposed_to_internet`
edge; `TestCorrelation_BuildsTheAttackPath` in `internal/collect/demo` pins both.

The recording is taken at twice the layout size (1280×800 layout, 2560×1600
pixels) and encoded at 1280 pixels wide with [gifski](https://gif.ski), which
gives each frame its own 256-colour palette.

## Run it

1. Start a stack with an LLM provider configured (`LLM_*` in `app.env`) and add
   the **demo** connector ([getting started](../../docs/getting-started.md)).
   Wait for the first correlation sweep: `GET /api/graph/status` should report
   29 nodes.
2. Save an admin session cookie to a file:

   ```sh
   curl -s -D - -o /dev/null -X POST http://localhost:8080/api/auth/login \
     -H 'Content-Type: application/json' \
     -d '{"email":"you@example.com","password":"..."}' |
     sed -n 's/^Set-Cookie: \(graph_session=[^;]*\).*/\1/p' > /tmp/vulngraph-cookie
   ```

3. Install the tools and record:

   ```sh
   cd scripts/record-gifs
   npm ci && npx playwright install chromium
   cargo install gifski        # or: brew install gifski
   COOKIE=/tmp/vulngraph-cookie OUT=../../docs/images/hero-dark.gif node hero.mjs
   ```

`BASE` selects another address (default `http://localhost:8080`) and `GIFSKI`
another gifski binary.

## In GitHub Actions

The **Record screenshots** workflow (`.github/workflows/record-screenshots.yaml`, run by hand) does all of
this on a runner: it boots `deploy/docker-compose`, adds the demo connector, waits for the graph and a
correlation sweep, runs `stills.mjs` and the `clips.mjs` scenes it is given, and uploads the images as the
`screenshots` artifact. With `open_pr` it also commits them to the `docs/refresh-screenshots` pull request.
It has no cluster, so it does not record the runtime clips or the disk-scan clip. With `hero` it also sets
an LLM from the `ANTHROPIC_API_KEY` repository secret and records the hero; without the secret that run fails
at the start. Each hero take calls the model, up to eight takes.

```sh
gh workflow run record-screenshots.yaml -R vulngraph/vulngraph --ref main -f open_pr=true
gh workflow run record-screenshots.yaml -R vulngraph/vulngraph --ref main -f clips= -f hero=true   # the hero only
```

## Stills

`stills.mjs` saves the docs and website screenshots of single screens (`STILLS` names each one: the
page, the steps of a `clips.mjs` scene, and the layout height or `full`) at a 1280 px layout and 2x pixels,
without the pointer. It changes no state and needs no LLM. The workflow also copies
`assets-internet-facing-dark` and `supply-chain-dark` to the website's `assets/assets.png` and
`assets/supply-chain.png`.

```sh
COOKIE=/tmp/vulngraph-cookie OUT_DIR=stills node stills.mjs                 # all of them
COOKIE=/tmp/vulngraph-cookie OUT_DIR=stills node stills.mjs overview-dark   # one
```

## Clips for the examples page

`clips.mjs` records one short clip per screen for `docs/examples.md`. A scene is
a list of steps (open a page, click, scroll, hold). These are plain captures at
real speed and need no LLM.

```sh
for scene in findings decisions posture drift identity assets data github diskscan runtime; do
  COOKIE=/tmp/vulngraph-cookie OUT=../../docs/images/clip-$scene-dark.gif node clips.mjs $scene
done
```

The `diskscan` scene opens the demo connector's disk scan control, then the web server's and the batch
worker's asset pages at their Disk scan panel. It assumes the opt-in is already done, like the other scenes assume a
synced estate, and that the demo is the only connector (the first "Configure disk scan" button is the one opened):
start the stack with `DISK_SCAN_ENABLED` and `DISK_SCAN_ENVELOPE_KEY` set, opt the demo connector in on the
Connectors page, then sync once the scan has run.

The `runtime` scene opens a Kubernetes workload's asset page (`RUNTIME_ASSET`, default
`shop-prod/deployment/shop/payments-api`), its Runtime events panel (a card's Details, then "Show all") and ends on the Blast radius
panel, which for a workload shows what its pods reach. It needs a cluster read by the Kubernetes connector
(the bundled demo estate has none) and delivered Falco and Tetragon events.

`PROBE=1 node clips.mjs <scene>` saves a still after each step instead of
recording, which is the quick way to check a scene after the UI changes.

## The runtime-ai clips

`runtime-ai.mjs` records the two clips with the assistant, chosen with `SCENE`:

- `critical` (`docs/images/clip-runtime-ai-dark.gif`): "Ask AI" on the critical rule of `shop-prod/deployment/shop/payments-api`.
  After the answer it scrolls the chat to the top and reads down.
- `expected` (`docs/images/clip-runtime-expected-dark.gif`): on an internal workload with a note
  (`shop-prod/deployment/shop/checkout`): the note, the Tetragon rule `interactive-shell` seen on several days with an agent's
  suggestion on it, "Ask AI" on that rule, then a person chooses "Edit and mark expected", types their own reason, picks an expiry
  and saves. The card moves under the Expected divider with who set it.

Both need a cluster collected by the Kubernetes connector (so the answer has exposure, permissions and findings to cite),
delivered Falco and Tetragon events, a note on the `expected` workload that describes its shell, and an LLM provider for the
chat. `RUNTIME_ASSET` names another workload.

```sh
COOKIE=/tmp/vulngraph-cookie AGENT_KEY=/tmp/vulngraph-agent-key SCENE=expected \
  OUT=../../docs/images/clip-runtime-expected-dark.gif node runtime-ai.mjs
```

The `expected` scene changes state, so each take first reads the rule's mark, clears it with the revision the read reports (whoever
set it), and has the admin API key in `AGENT_KEY` propose it again through the MCP `mark_runtime_event_expected` tool. That tool
only accepts a rule that already has events on the asset, so deliver the events first. `OWN_REASON` replaces the reason the person
types. Say so wherever the clips are used:

- **The wait for the model is cut to about a second**, and playback is 1.3 times faster than captured. The reply is what the
  model returned in that take.
- **A take is repeated, up to three times,** when a step fails. Two recordings never match word for word.

`ANSWER_OUT` saves the panel's text, and `PROBE=1` saves a still after each step. Oversized output can be shrunk with
`gifsicle -O3 --lossy=40` (a higher value for a long clip).

## The runtime stills

`runtime-stills.mjs` saves a still of a workload's Runtime events panel at a 1000 px layout and 2x pixels, without the
navigation bar or pointer. `ASSET` is the workload, `OUT` the file, `EXPAND=0` leaves "Show all" alone. It changes no state: for
`docs/images/runtime-expected-dark.png` run the `expected` clip first (or mark the rule by hand) so the card shows its mark.

```sh
COOKIE=/tmp/vulngraph-cookie ASSET=shop-prod/deployment/shop/payments-api OUT=../../docs/images/runtime-events-dark.png node runtime-stills.mjs
COOKIE=/tmp/vulngraph-cookie ASSET=shop-prod/deployment/shop/checkout EXPAND=0 OUT=../../docs/images/runtime-expected-dark.png node runtime-stills.mjs
```

## What the hero recording changes

Say so wherever the GIF is used: it is not a raw screen capture.

- **Playback is 1.5× faster**, and the time spent waiting for the model is cut
  to about a second. The model's replies are what it actually returned.
- **The cards are dragged into place** (the repository, service and internet on
  a diagonal; the four cards on the attack path in a zigzag), with the dragging
  cut. The force layout often places a card on top of an edge label.
- **The script leaves fullscreen before asking the assistant**, because the
  assistant opens underneath a fullscreen canvas.
- **A take is repeated, up to eight times**, when the model's Cypher returns
  nothing usable or a label is still hidden. The model's output differs between
  runs, so two recordings never match word for word.

## What to know

- Frames are captured as full-quality JPEG screenshots because PNG capture is
  about three times slower and samples motion too coarsely. They are converted
  back to PNG with `sips` on macOS and ImageMagick elsewhere (`magick`, or
  ImageMagick 6's `mogrify` on Ubuntu, which the workflow uses).
- Check the result in the rendered README on GitHub, in both themes, before
  committing it. Keep the file under about 10 MB.

# Recording the README GIF

`hero.mjs` drives a running Vulngraph in headless Chromium and writes
`docs/images/hero-dark.gif`. On the bundled demo estate it:

1. types a question into "Ask in plain English" and runs the generated Cypher;
2. opens the result fullscreen and highlights the attack path from the internet
   to an administrator role;
3. opens the exposed server's card;
4. clicks "Ask AI about this node" and shows the assistant's answer.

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
   npm install --no-save playwright && npx playwright install chromium
   cargo install gifski        # or: brew install gifski
   COOKIE=/tmp/vulngraph-cookie OUT=../../docs/images/hero-dark.gif node hero.mjs
   ```

`BASE` selects another address (default `http://localhost:8080`) and `GIFSKI`
another gifski binary.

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

The `runtime` scene opens a Kubernetes workload's asset page (`RUNTIME_ASSET`) at its Runtime events panel; it needs a
cluster with delivered events, which the bundled demo estate does not have.

`PROBE=1 node clips.mjs <scene>` saves a still after each step instead of
recording, which is the quick way to check a scene after the UI changes.

## The runtime-ai clip

`runtime-ai.mjs` records `docs/images/clip-runtime-ai-dark.gif`: a workload's Runtime events panel with one rule an agent
suggested as expected, "Ask AI" on "Terminal shell in container" with the assistant's answer, and "Mark as expected" saved
on that rule. It needs a cluster with delivered Falco and Tetragon events (the `runtime` scene's), a note on the workload
that describes the shell, and an LLM provider for the chat. `RUNTIME_ASSET` names the workload.

```sh
COOKIE=/tmp/vulngraph-cookie AGENT_KEY=/tmp/vulngraph-agent-key OUT=../../docs/images/clip-runtime-ai-dark.gif node runtime-ai.mjs
```

The recording changes state, so each take first clears the shell rule's mark and has the admin API key in `AGENT_KEY`
propose the other rule through the MCP `mark_runtime_event_expected` tool. Say so wherever the clip is used:

- **The wait for the model is cut to about a second**, and playback is 1.3 times faster than captured. The reply is what
  the model returned in that take.
- **A take is repeated, up to six times,** when a step fails. Two recordings never match word for word.

`ANSWER_OUT` saves the panel's text, and `PROBE=1` saves a still after each step.

## What the hero recording changes

Say so wherever the GIF is used: it is not a raw screen capture.

- **Playback is 1.5× faster**, and the time spent waiting for the model is cut
  to about a second. The model's replies are what it actually returned.
- **The four cards on the path are dragged into a zigzag** before the path is
  highlighted, with the dragging cut. The force layout often places a card on
  top of an edge label.
- **The script leaves fullscreen before asking the assistant**, because the
  assistant opens underneath a fullscreen canvas.
- **A take is repeated, up to eight times**, when the model's Cypher returns
  nothing usable or a label is still hidden. The model's output differs between
  runs, so two recordings never match word for word.

## What to know

- Frames are captured as full-quality JPEG screenshots because PNG capture is
  about three times slower and samples motion too coarsely. They are converted
  back to PNG with `sips` on macOS and ImageMagick (`magick`) elsewhere. Only
  the macOS path has been run.
- Check the result in the rendered README on GitHub, in both themes, before
  committing it. Keep the file under about 10 MB.

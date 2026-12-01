# Recording the README GIF

`hero.mjs` drives a running Vulngraph in headless Chromium and writes
`docs/images/hero-dark.gif`: a Cypher query on the bundled demo estate, its
result, then the attack path from the internet to an administrator role.

The recording is taken at twice the layout size (1280×800 layout, 2560×1600
pixels) and encoded at 1600 pixels wide with [gifski](https://gif.ski), which
gives each frame its own 256-colour palette. A GitHub README is at most about
900 pixels wide, so the GIF stays sharp on a high-density screen.

## Run it

1. Start a stack and add the **demo** connector
   ([getting started](../../docs/getting-started.md)). Wait for the first
   correlation sweep: `GET /api/graph/status` should report 29 nodes.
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

## What to know

- The graph's force layout is different on every run. The script records again,
  up to eight times, when a node card or another label covers an edge label on
  the highlighted path.
- Frames are captured as full-quality JPEG screenshots because PNG capture is
  about three times slower and samples motion too coarsely. They are converted
  back to PNG with `sips` on macOS and ImageMagick (`magick`) elsewhere. Only
  the macOS path has been run.
- Check the result in the rendered README on GitHub, in both themes, before
  committing it. Keep the file under about 5 MB.

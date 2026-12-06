# Online demo

The read-only online demo on GitHub Pages: the real web GUI from `wwwroot/`, with `mock-api.js` in front of it. The mock signs in a demo Admin and answers `/api/*` in the browser from made-up records (fictitious servers, users and files). Nothing here is part of the product, and the release builds do not contain this folder.

- `mock-api.js`: the made-up records and the answers to the GUI's requests. Changes (saving settings, scans, tests) are refused with a "read-only demo" message.
- `build-site.sh`: builds the site into `_site/` (the GUI under `demo/`, and a root page that opens it).
- `.github/workflows/pages.yml`: builds and publishes the site when a release is published, when this folder changes, or when run by hand.

To try it locally, run `bash demo/build-site.sh` and serve `_site/` with any static web server.

When the GUI calls an endpoint the mock does not know, the demo shows the read-only message instead of the data. Add the endpoint to `GET` in `mock-api.js` when a new screen needs it.

# r2-webdav

Use Cloudflare Workers to provide a WebDav interface for Cloudflare R2.

Currently the server advertises WebDAV Class 1 and Class 2 (LOCK/UNLOCK) support.

## Arcade deployment (this fork)

This fork binds the Worker named `r2-webdav` to the existing `arcade` R2 bucket in the default jurisdiction. Keep the bucket private.

In [Cloudflare Workers & Pages](https://dash.cloudflare.com/?to=/:account/workers-and-pages), create a Worker from the GitHub repository `to-shreds/r2-webdav`, branch `main`. The Worker name must match `r2-webdav`. Use the repository root, leave the optional build command empty, and use `npx wrangler deploy` as the deploy command. Cloudflare's Git integration will install dependencies and build the Worker.

After the initial deploy, open the Worker > Settings > Variables and Secrets and add two runtime secrets, `USERNAME` and `PASSWORD`. Use a unique strong ASCII password and a username without a colon. Do not put credentials into Git or the build settings. Deploy the secret changes. Until both secrets are present, all requests receive 503; afterwards unauthenticated data requests receive 401.

In Solid Explorer add a WebDAV connection with HTTPS, port 443, the actual Worker hostname (shown in the dashboard), root path `/`, and the two credentials. First verify that an unauthenticated browser request prompts for credentials, and that incorrect credentials fail. Test creating, listing, uploading, downloading, renaming, and deleting a disposable file and folder.

Create directories through WebDAV for now: upstream expects its own directory metadata markers, so folders created directly in the R2 dashboard may not appear in WebDAV listings. The root is protected against deletion. The upstream upload handler buffers the request; ordinary N64 ROM sizes should fit but large files, bulk operations, or deep trees can hit Cloudflare request, memory, CPU, or subrequest limits. Use an S3-compatible client for large files. A Cloudflare deployment and Solid Explorer compatibility test are still required.

## Usage

Change wrangler.toml to your own.

```toml
[[r2_buckets]]
binding = 'bucket' # <~ valid JavaScript variable name, don't change this
bucket_name = 'arcade'
```

Then use wrangler to deploy.

```bash
wrangler deploy

wrangler secret put USERNAME
wrangler secret put PASSWORD
```

## Development

With `wrangler`, you can run and deploy your Worker with the following commands:

```sh
# run your Worker in an ideal development workflow (with a local server, file watcher & more)
$ npm run dev

# deploy your Worker globally to the Cloudflare network (update your wrangler.toml file for configuration)
$ npm run deploy
```

## Test

Use [litmus](https://github.com/notroj/litmus) to test.

GitHub Actions runs the `basic`, `copymove`, `props`, and `locks` litmus suites against `wrangler dev --local`.
The `http` suite is currently excluded because local Workers runs still time out on the interim `Expect: 100-continue` response check.

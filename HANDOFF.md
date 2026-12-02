# R2 WebDAV handoff

Source: `to-shreds/r2-webdav`, main; fork of abersheeran/r2-webdav. Runtime source `src/index.ts` blob b6a8e45afa2854a66f79804d1fc91682f9df230c; config blob 1690e6b18921d0e65cf095ca0ba639c8a1952173. Setup in README. ProjectStatus: `projects/r2-webdav/STATUS.md`.

Purpose: Solid Explorer access to private Arcade R2 storage without S3 compatibility issues or local server. Existing bucket `arcade`, default jurisdiction; Worker name `r2-webdav`, binding `bucket`. Runtime secrets `USERNAME` and `PASSWORD` must be set directly in Cloudflare; never commit them. Fail closed before secrets exist. Keep HTTPS and bucket private.

Completed: bound bucket, guarded missing auth, disabled response caching, blocked bucket-root deletion/copy/move and moves onto ancestors, and handled R2 conditional PUT null result. 32 targeted checks extracted from modified source passed with simulated HTTP/R2 dependencies. Remote source and config reread. No full Wrangler build, litmus suite, deployed endpoint, or actual Solid Explorer/Cloudflare test. Container DNS could not resolve GitHub, preventing checkout/dependency installation. No Cloudflare account connector available.

Next: user connects GitHub repo in Cloudflare Workers & Pages, deploys Worker, adds two runtime secrets, tests wrong/no credentials and disposable file/folder transfers. Report actual Worker URL and results. Keep credentials out of chat and repo. Upstream expects WebDAV directory markers; create directories through Solid Explorer. Upstream PUT buffers the body; large uploads and large recursive operations may hit Workers limits. Do not assume the separate Arcade emulator integration is done.

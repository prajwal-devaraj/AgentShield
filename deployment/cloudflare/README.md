# Cloudflare Pages deployment

Public origins:

- https://agentshield-prajwal.pages.dev
- https://servicedesk-prajwal.pages.dev

Both websites are built using scripts/build-site.mjs
with production deployment mode and the exact origins above.

Copy each site's _headers configuration into its corresponding
production build directory. Copy 404.html into both builds.

Deploy each build using Wrangler 4.176.0 and the development branch.

Public transport and static asset hosting are provided by Cloudflare.
The native Node.js HTTPS hosting engine is independently implemented
and tested, but is not serving this public deployment.

The ServiceDesk bridge permits only the configured AgentShield origin.
All demonstrated service data is fictional.

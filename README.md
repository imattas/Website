# Ian Mattas — Portfolio

Portfolio site for CTF competition results, security research, writing, and
software projects.

The site uses a vinext and Cloudflare Worker build. The Worker serves the
portfolio and its data endpoints, including GitHub project data and CTFtime
contest results.

## Local development

```bash
npm install
npm run dev
```

This starts the site at `http://localhost:3000`.

## Cloudflare Worker

Build the Worker locally with:

```bash
npm run build:worker
```

When the project is ready to deploy, use:

```bash
npm run deploy:worker
```

Deployment requires Cloudflare authentication and the appropriate account
configuration in `cloudflare.config.ts`.

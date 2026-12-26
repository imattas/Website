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

The `Deploy Cloudflare Worker` workflow publishes the vinext app on pushes to
`main` and can also be started from the Actions tab. Add a repository Actions
secret named `CLOUDFLARE_API_TOKEN` with permission to deploy the Worker and
manage its custom domain. The Worker configuration in `cloudflare.config.ts`
serves the site at `ianmattas.com`.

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

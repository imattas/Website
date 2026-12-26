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

## GitHub Pages

The `Deploy to GitHub Pages` workflow builds the site as a static export and
publishes it from the `out` directory. It runs on pushes to `main` and can also
be started from the Actions tab. In the repository settings, set **Pages → Build
and deployment → Source** to **GitHub Actions**. The workflow sets the project
site base path automatically, including for a user or organization site.

Build the same static artifact locally with:

```bash
npm run build:github-pages
```

GitHub Pages cannot run the site's API endpoints. The projects list loads
public repositories directly from GitHub's public API in the visitor's browser,
so it stays current without a Worker or API token. GitHub applies its usual
unauthenticated API rate limit. API-backed search remains unavailable in this
deployment. This GitHub Pages workflow publishes directly from GitHub Actions
and does not deploy or depend on a Cloudflare Worker. The Cloudflare Worker
commands above remain available as a separate deployment option.

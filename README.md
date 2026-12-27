# Dependabot Vulnerability Dashboard

A local, read-only dashboard that shows every open Dependabot alert across all repositories you own, in one place. It has zero npm dependencies and uses only Node.js 18+ built-ins.

## Run

1. Create a fine-grained personal access token at https://github.com/settings/personal-access-tokens/new
   - Repository access: **All repositories**
   - Permissions: **Dependabot alerts: Read-only**, **Metadata: Read-only**, and optionally **Pull requests: Read-only** (to link open Dependabot fix PRs)
2. Put the token in a local `.env` file (gitignored), or export it in your shell:

   ```sh
   cp .env.example .env
   # edit .env and set GH_TOKEN=your_token
   npm start
   ```

3. Open http://127.0.0.1:4177

Set `PORT` to use a different port.

## Features

- Scans all owned repositories (public and private) through the GitHub GraphQL API, with pagination for repositories, alerts, and pull requests.
- Summary counts: total open alerts, critical, high, moderate, low, repositories affected, and open Dependabot PRs.
- Filters: text search, severity, repository, visibility, ecosystem, "Has Fix Version", "Hide Archived Repos". Sort by severity, newest, repository, or CVSS score.
- Each alert links to its GitHub alert page, advisory, and any matching open Dependabot fix PR.
- Export the currently filtered rows as CSV or JSON, generated in the browser.
- Results are cached in memory for 2 minutes. **Refresh** forces a live scan.

## Security

- The server binds only to `127.0.0.1` and rejects requests whose `Host` header is not localhost.
- `GH_TOKEN` is read on the server from the environment or `.env`. It is never sent to the browser, logged, or included in error messages.
- Strict Content-Security-Policy and other security headers on every response.
- The UI renders all GitHub data with `textContent` / `createElement`, and only links to `https://github.com/` and `https://nvd.nist.gov/` URLs.
- Never commit `.env`.

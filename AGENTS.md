# Sentinel

Sentinel is the AI API security project in the `reputation-api` folder. Read `README.md`, `DESIGN.md`, and relevant local documentation before changing behavior.

Implementation is under `src/`, tests under `test/`, shared packages under `packages/`, integrations under `integrations/`, and tools under `tools/`. `package.json` provides `npm test`, `npm run typecheck`, and `npm run check`; choose checks appropriate to the change and report results.

Some verification scripts use PostgreSQL or live services; migrations can apply changes. Inspect commands and configured targets before running them. Keep secrets and user data private, and distinguish tested protection from claims that have not been verified.

On 2026-11-13, `docker compose config --no-env-resolution` reported project name `reputation-api`; a temporary copy under a folder named `Sentinel` reported `sentinel`. The Compose file also defines relative data and model bind mounts. This was a configuration simulation, not a live Docker test. Before moving the source, inspect the current project name, mount paths, runtime state, and the separately documented Sentinel Docs/Website sibling dependency.

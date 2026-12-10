// Preloaded via `node --import ./tests/setup-env.ts` for every test file.
//
// Unit/E2E tests run plain shells (plugin hooks, terminals, sandbox commands) on whatever machine runs them:
// GitHub Actions runners (non-root Linux, userns often restricted by AppArmor), dev laptops, Docker.
// The production sandbox is FAIL-CLOSED on Linux when neither bwrap nor uid_jail (root) is available;
// that policy has dedicated real-Docker tests, so general test files opt out of it explicitly.
if (!process.env.SANDBOX_ALLOW_UNJAILED) {
  process.env.SANDBOX_ALLOW_UNJAILED = "true"
}

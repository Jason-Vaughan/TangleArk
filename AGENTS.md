# Running tests

Use `testament run --suite container --json -- tests/test_registry.py` for a focused run and
`testament run --suite container --json` for the full pytest suite when enrolled in the shared pool.
Check the verdict, skips and runner names. A local fallback does not prove pool execution.

Testament sends the worktree, including uncommitted and untracked files. Check
`git status --short --untracked-files=all` before submitting. Use a clean public
checkout with synthetic fixtures. Keep credentials, archives and private data out.

See CONTRIBUTING.md for local setup and the separate platform and release checks.

Run the backup tests on a macOS host with `testament run --suite macos --skip-secrets --no-fallback`.

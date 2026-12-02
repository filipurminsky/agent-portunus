# Editing the Strict Policy

Applies to changes to `policy/strict.policy` (shipped, public) and `policy/local.policy`
(the user's own, gitignored; merged with it live, same format).

## Format

`[group]` / `[group] off`, then `HOST  METHODS  [PATH_GLOBS]`.

- `*.domain` matches subdomains only (add the apex separately).
- In paths, `*` is one segment and `**` is any.
- Rules are a union.
- Company, customer or personal hosts never go in `strict.policy` (it is public); put them
  in `local.policy`. `sandbox allow` writes to the `[local]` group there.
- `[group] off` only disables groups in the same file.

## Rules

- Default to `GET,HEAD`. Add other methods only for a specific path that requires it
  (e.g. `git-upload-pack`, `npm audit`), and say why in a comment.
- Don't add upload/publish endpoints (`git-receive-pack`, `uploads.github.com`,
  `upload.pypi.org`, registry PUTs, gists, ghcr.io).
- Don't add hosts where third parties host content and can read access logs, even GET-only
  (`*.github.io`, `*.readthedocs.io`, `storage.googleapis.com`, `*.netlify.app`,
  `*.vercel.app`, Docker Hub). URLs alone can carry data out.
- Don't add cloud APIs (`*.amazonaws.com`, ...). Docs are fine.
- Every non-obvious rule or exclusion gets a comment.

## After changing the shipped policy

- Update the expected allow/deny lists in `proxy/test_policy.py`.
- Update the group table in the [security guide](../security.md#egress-modes).
- Run `python3 proxy/test_policy.py` and `bin/sandbox policy-check`.
- Spot-check with `bin/sandbox policy-test METHOD URL`, e.g.
  `bin/sandbox policy-test POST https://github.com/o/r/git-receive-pack` (expect DENY).

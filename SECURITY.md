# Security policy

## Reporting a flaw in OpenSAST

Please do not open a public issue. Use **Security > Report a vulnerability** on the repository's GitHub page, which only the
maintainer can read. Say which version, what you scanned (a small file is best) and what happened.

Only the latest release gets fixes.

## What counts

OpenSAST reads code that nobody has checked, so these matter most:

- scanning a project runs any of its code, or reads or writes outside the scanned folder and the report;
- a report (HTML, Markdown, SARIF) runs a script or loads something because of what was in the scanned code;
- a secret is shown in full where the report says it is masked, or is sent anywhere without one of the options below;
- scanned code makes the AI triage act on instructions hidden in it.

A file that makes a scan very slow is a bug; an ordinary issue is fine. So is a missed flaw or a wrong finding.

## What leaves your machine

Nothing, unless you ask for it:

- `--verify-secrets` (`--verify` for `opensast secrets`) sends a credential to its own provider to see if it is live;
- `--osv` sends the names and versions of your dependencies to api.osv.dev;
- the AI options send parts of the code to the provider you configured;
- scanning a repository by its address downloads it.

# Security policy

## Reporting a vulnerability in vibecheck

If you find a way to make vibecheck itself unsafe — a rule file that can be
made to exfiltrate the code it scans, a path traversal in the installer, a
crash on untrusted input that is worse than a crash — please open a
[private security advisory](https://github.com/Selahattinozdmr/vibecheck/security/advisories/new)
rather than a public issue. I will reply within a week.

This is a small, single-maintainer project, so there is no bug bounty and no
SLA beyond that.

## Reporting a vulnerability in a project that vibecheck flagged

Please do not open an issue here with someone else's leaked credential. Follow
the project's own security policy, or report it to the maintainer privately.
Rotating the key is always the first step; removing it from a repo without
rotating it does not fix anything.

## What vibecheck does with your code

Nothing leaves your machine. The scanner reads files, applies embedded YAML
rules, and prints findings. There is no telemetry, no crash reporting, and no
network request — including during install, once the binary is on disk.

The installer downloads release artifacts from GitHub and verifies them
against the release's `checksums.txt`.

# Security Policy

## Reporting a Vulnerability

If you find a security problem in File Integrity & Hash Checker, please report it privately by email to
**faizi.cybsec@gmail.com** instead of opening a public issue.

- Include what you found, the steps to reproduce it, and the version (`hash-checker --version`).
- Do not include real credentials, signing keys or sensitive files in your report.
- Please give me a reasonable amount of time to look into it before sharing details publicly.

This is a personal open-source project. There is no bug-bounty program.

Repository: https://github.com/faizi-cybsec/file-hash-checker

## Supported Versions

Security fixes target the latest release only.

## Scope notes

The tool is only as trustworthy as the place its baselines are stored. An unsigned baseline can be edited by anyone who
can write to it; use `--sign` (HMAC) or keep manifests somewhere an attacker cannot rewrite. MD5 and SHA-1 are provided
for integrity checks and IOC matching, not collision resistance.

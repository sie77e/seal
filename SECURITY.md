# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |
| < 1.0   | No        |

## Reporting a vulnerability

Please report vulnerabilities privately, not in public issues or pull requests.

Use GitHub Private Vulnerability Reporting: open the
[Security tab](https://github.com/sie77e/seal/security) of the repository and choose
**Report a vulnerability** to create a private security advisory.

Include the affected version, steps to reproduce using synthetic data only, and the impact.
Never include real credentials.

You can expect an acknowledgment within 7 days.

## Scope

`seal` is a defensive tool for auditing local repositories that you own or are authorized to
audit. Reports should concern `seal` itself, for example path traversal or symlink escape out
of the scan root, or a secret value that appears unredacted in a report.

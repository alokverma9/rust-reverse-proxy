# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.x (latest minor) | ✅ |
| < 1.0 | ❌ (pre-release) |

## Reporting a vulnerability

Please **do not open a public issue** for security problems.
Use GitHub's **"Report a vulnerability"** (private advisory) on this repository, or email `<SECURITY_CONTACT>`.
Include: affected version/commit, configuration (redact secrets), reproduction steps or proof of concept, and impact.

**What to expect:** acknowledgement within 3 business days; a status update within 10 business days; coordinated disclosure once a fix is released. This is a volunteer project — there is no bug bounty.

## Scope

In scope: the `ferrogate` binary, container image, and default configuration.
Out of scope: vulnerabilities in third-party backends, misconfiguration that disables documented protections, denial of service requiring resources beyond documented limits.

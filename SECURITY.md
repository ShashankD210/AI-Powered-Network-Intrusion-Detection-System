# Security Policy

## Supported Versions

Security fixes are currently applied to the latest version on the default branch (main). Older releases are not guaranteed to receive security updates.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately through GitHub's Report a vulnerability feature (Security tab) rather than opening a public issue. Include affected versions, reproduction steps, impact, and any suggested mitigation. Do not include live credentials, personal data, or production packet captures.

We aim to acknowledge reports within 7 days and provide an initial assessment within 14 days. These are targets, not guarantees. We will coordinate a fix and disclosure timeline with the reporter before publishing details.

## Deployment guidance

The API can start and stop host services and inspect local configuration. Keep it bound to loopback unless protected by an authenticated reverse proxy and network firewall. Never publish .env files, model artifacts containing sensitive data, packet captures, or runtime logs.

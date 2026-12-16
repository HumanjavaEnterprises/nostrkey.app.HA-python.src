# Security Policy

## Reporting a vulnerability

Please report security problems privately. Do not open a public issue.

Use GitHub's private reporting: https://github.com/HumanjavaEnterprises/nostrkey.app.HA-python.src/security/advisories/new

Please include what is affected, how to reproduce it, and the version you used.

## What to expect

- We acknowledge reports within **3 business days**.
- We give an initial assessment within **7 business days**.
- We agree a disclosure timeline with you before anything is made public, and credit you
  if you wish once a fix is released.

## Supported versions

Security fixes go into the latest version on the `main` branch. Please update before
reporting.

| Version | Supported |
|---|---|
| 0.2.3 and newer | Yes |
| Older | No, please update |

## Scope notes

- The tiered reveal protocol is a security boundary: any path that lets an
  agent (or a prompt injected into one) surface an nsec without the required
  level of operator confirmation is in scope and high priority. One limit
  is known and documented in the README ("What the gate does not protect
  against"): an agent that can read the host environment can read the
  reveal code.
- Tool-level bypasses (calling internals directly to skip a gate) are in scope.
- Vulnerabilities in dependencies should go to the upstream project first;
  tell us too if this plugin's usage of the dependency makes it exploitable.

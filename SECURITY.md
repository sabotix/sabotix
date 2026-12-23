# Security policy

## Supported versions

Security fixes are made for the last two minor versions of Sabotix. A minor version is the `x.y` of a release `x.y.z`. Older versions get no security fix; upgrade to a supported one.

## Reporting a vulnerability

Report privately. Do not open a public issue, pull request or discussion for a vulnerability.

1. **Preferred:** [open a private report](https://github.com/sabotix/sabotix/security/advisories/new) with GitHub private vulnerability reporting (the **Security** tab, **Report a vulnerability**).
2. **Alternative:** write to <contact@sabotix.app>.

Please include:
- the version, and how you run it (container image or source);
- what you found and what an attacker gains;
- the steps to reproduce it, or a proof of concept;
- whether you have told anyone else.

Do not include real secrets or other people's data. If you hold such data because of the issue, say so and describe it instead of attaching it.

## What to expect

| Step | When |
|---|---|
| We confirm that we received your report | within 2 business days |
| We tell you whether we accept it as a vulnerability, or why not | within 5 days |
| We tell you the plan and the expected date of a fix | within 5 days |
| We update you on progress | at least every 7 days until it is closed |

These times are what the project commits to as its practice. They are not a warranty or a service contract; the software is provided without warranty, as the licence says.

These times apply to security reports only. Other support is best effort and has no response-time promise (see [SUPPORT.md](SUPPORT.md)).

## Coordinated disclosure

- We ask you to keep the details private until a fix is released, or until we have agreed a date with you.
- We fix the issue in the supported versions and then publish a security advisory that names the affected and fixed versions.
- We credit you in the advisory if you want to be credited. Tell us how you want to be named, or that you prefer not to be.
- If you think we are not acting on a report, tell us at the address above before you publish.

## Out of scope

These are not handled as security vulnerabilities. Use a normal issue for them where they are bugs.

- Versions that are no longer supported.
- Findings of an automated scanner with no demonstration of impact.
- Missing hardening in a deployment that someone else configured (for example no TLS at the ingress, or default credentials chosen by the operator).
- Vulnerabilities in a third-party component that Sabotix does not make reachable. Report these to the component's project. If Sabotix is exposed through it, report that here.
- Denial of service by sending a very large volume of traffic.
- Social engineering of maintainers or users, and physical attacks.
- Reports that need access an attacker already has as an administrator of the installation, unless they give access beyond what an administrator has.

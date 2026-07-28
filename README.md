# nis2scan

**Compliance-as-code for the NIS2 Directive.** Scan your infrastructure code (Terraform, Ansible) and CI/CD pipelines, and get a gap report mapped to concrete NIS2 requirements — per article, with severity and remediation guidance.

> ⚠️ Work in progress. See [ROADMAP.md](ROADMAP.md) for current status.

<!-- TODO: replace with an actual screenshot of the HTML gap report once one is captured manually -->

## Why

The NIS2 Directive (EU 2022/2555) extends cybersecurity obligations to thousands of "essential" and "important" entities across the EU. Most mid-sized organizations are tackling compliance with spreadsheets and consultants. Meanwhile, much of the evidence auditors ask for — logging, access control, encryption in transit, vulnerability management — already lives in infrastructure code.

`nis2scan` reads that code and answers a simple question: **where does your infrastructure fall short of NIS2, and what do you fix first?**

Existing compliance-as-code tools map findings to CIS, SOC 2, or PCI-DSS. NIS2 mapping is the gap this project fills.

## What it does

```
$ nis2scan scan ./infra --report report.html

  nis2scan v0.1.0 — scanning ./infra

  Parsed 21 resources against 25 checks
  ✖ 25 findings

  CRITICAL [Art. 21(2)(h)] Load balancer listener does not enforce TLS     infra/logging.tf:1
  HIGH     [Art. 21(2)(i)] IAM policy grants wildcard actions              infra/iam.tf:1
  CRITICAL [Art. 21(2)(i)] SSH allows root login                          infra/playbook.yml:4
  ...

  Gap report written to report.html
```

Each check is declarative YAML: a detection rule, the NIS2 article it maps to, severity, and remediation guidance. The scan output is a human-readable HTML gap report you could hand to management — organized by NIS2 requirement area, not by file.

## NIS2 coverage

Checks map to the cybersecurity risk-management measures in **Article 21(2)** of the Directive:

| Area | Article | Checks |
|---|---|---|
| Incident handling | 21(2)(b) | 4 |
| Backup & recovery, crisis management | 21(2)(c) | 2 |
| Supply chain security | 21(2)(d) | 4 |
| Security in acquisition, development & maintenance (incl. vulnerability handling) | 21(2)(e) | 4 |
| Policies to assess effectiveness of measures | 21(2)(f) | not mapped yet |
| Cyber hygiene & training | 21(2)(g) | not mapped yet |
| Cryptography & encryption | 21(2)(h) | 3 |
| Access control & asset management | 21(2)(i) | 8 |
| MFA & secured communications | 21(2)(j) | not mapped yet |

25 checks total (15 Terraform, 10 Ansible). `nis2scan checks list` always reflects the current, real count — the table above may lag behind it.

(f), (g) and (j) don't have checks yet: they're hard to verify reliably from static infrastructure code alone (training records, effectiveness reviews, MFA enforcement), and a wrong article citation is worse than a missing one.

## Install & usage

```bash
pip install nis2scan        # (planned — for now: pip install -e .)

nis2scan scan <path>                     # scan a directory
nis2scan scan <path> --report out.html   # write HTML gap report
nis2scan scan <path> --format json       # machine-readable output
nis2scan checks list                     # list all checks and their NIS2 mapping
```

Exit code is non-zero when findings at or above the configured severity threshold exist — so it drops straight into CI:

```yaml
# .github/workflows/compliance.yml
- name: NIS2 compliance scan
  run: nis2scan scan ./infra --fail-on high
```

Or use the bundled GitHub Action, which installs and runs `nis2scan` for you:

```yaml
- uses: MrNeto17/nis2scan@main
  with:
    path: ./infra
    fail-on: high
    report: nis2scan-report.html # optional
```

## Writing checks

Checks live in `checks/` as YAML. `detect` names the resource type(s) to match and a list of
attribute conditions — all conditions must hold (AND) for the check to fire. Supported operators:
`equals`, `not_equals`, `contains`, `not_contains`, `exists`, `not_exists`. Example:

```yaml
id: TLS-001
title: Load balancer listener does not enforce TLS
nis2:
  article: "21(2)(h)"
  area: "Cryptography and encryption"
severity: critical
targets: [terraform]
detect:
  resource_types: [aws_lb_listener, aws_elb]
  conditions:
    - attribute: protocol
      operator: equals
      value: HTTP
remediation: >
  Configure the listener to use HTTPS or TLS protocol with a valid ACM
  certificate, and redirect any plaintext HTTP listener to it.
```

`attribute` supports dotted paths into nested Terraform blocks, e.g. `ingress.cidr_blocks` walks
into every `ingress { ... }` block on a resource. Every check needs a test in `tests/test_checks.py`
with a snippet that triggers it and one that doesn't.

## Disclaimer

`nis2scan` supports compliance work; it does not certify compliance. NIS2 obligations depend on national transposition and organizational measures beyond infrastructure code. Use the gap report as an engineering input, not a legal assessment.

## License

MIT

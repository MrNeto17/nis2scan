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

  Parsed 24 resources against 28 checks
  ✖ 28 findings

  CRITICAL [Art. 21(2)(h)] Load balancer listener does not enforce TLS  aws_lb_listener.syslog_forwarder  infra/logging.tf:1
  HIGH     [Art. 21(2)(i)] IAM policy grants wildcard actions  aws_iam_policy.admin_everything  infra/iam.tf:1
  CRITICAL [Art. 21(2)(i)] SSH allows root login  Allow root login over SSH (lineinfile)  infra/playbook.yml:4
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
| Access control & asset management | 21(2)(i) | 11 |
| MFA & secured communications | 21(2)(j) | not mapped yet |

28 checks total (18 Terraform, 10 Ansible). `nis2scan checks list` always reflects the current, real count — the table above may lag behind it.

(f), (g) and (j) don't have checks yet: they're hard to verify reliably from static infrastructure code alone (training records, effectiveness reviews, MFA enforcement), and a wrong article citation is worse than a missing one.

## Install & usage

```bash
pip install nis2scan        # (planned — for now: pip install -e .)

nis2scan scan <path>                     # scan a directory
nis2scan scan <path> --report out.html   # write HTML gap report
nis2scan scan <path> --sarif out.sarif   # write SARIF (GitHub code scanning)
nis2scan scan <path> --format json       # machine-readable output on stdout (also: sarif)
nis2scan scan <path> --fail-on high      # exit 1 if any finding is high or critical
nis2scan checks list                     # list all checks and their NIS2 mapping
```

Terraform variables are resolved from `variable` defaults, `locals`, `terraform.tfvars` and
`*.auto.tfvars` in the same directory. Files that fail to parse are skipped with a warning
instead of aborting the scan. `.terraform/`, `.git/`, virtualenvs and `node_modules/` are never
scanned.

Exit codes: `0` scan ran (threshold not met), `1` a finding at or above `--fail-on` exists,
`2` the scan couldn't run (invalid option, check catalog or config). That makes it drop straight
into CI:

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
    sarif: nis2scan.sarif        # optional
    config: .nis2scan.yml        # optional, defaults to <path>/.nis2scan.yml
```

To see findings in the repository's *Security → Code scanning* tab and as PR annotations, upload
the SARIF file (the job needs `permissions: security-events: write`):

```yaml
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: nis2scan.sarif
```

## Suppressing findings

Accepted risks shouldn't block CI forever — but they should stay visible. Suppressed findings are
left out of the findings count and `--fail-on`, and listed with their reason in the HTML report and
SARIF output.

**Inline**, in a comment inside the resource/task or on the line right above it:

```hcl
# nis2scan:ignore STORAGE-001 -- public static website, no sensitive data
resource "aws_s3_bucket" "website" {
  acl = "public-read"
}
```

Leave out the check ids to silence every check on that resource. The same comment works in
Ansible YAML above a task.

**In a config file**, `.nis2scan.yml` at the root of the scanned directory (or `--config`):

```yaml
skip_checks: [SUPPLY-001]            # never run these checks
exclude_paths: ["legacy/*"]          # don't parse these files (globs relative to scan root)
severity_overrides:
  VULN-001: low
ignore:                              # each rule needs a reason
  - check: ACCESS-002                # check id, globs allowed ("SUPPLY-*"); default "*"
    path: "bastion/*"                # file glob relative to scan root; default "*"
    resource: aws_security_group.bastion  # resource address glob; default "*"
    reason: "Bastion host, access restricted by NACL"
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
into every `ingress { ... }` block on a resource. A few more building blocks:

- **`default`** — the value assumed when the attribute is absent. Use it when the provider's
  default is the insecure one, so leaving the attribute out is caught too:
  ```yaml
  - attribute: storage_encrypted
    operator: equals
    value: false
    default: false
  ```
- **`any_of`** — an OR-group of conditions:
  ```yaml
  - any_of:
      - { attribute: cidr_blocks, operator: equals, value: "0.0.0.0/0" }
      - { attribute: ipv6_cidr_blocks, operator: equals, value: "::/0" }
  ```
- **`within`** (on `detect`) — evaluate the conditions against each nested block on its own, so
  they must all hold in the *same* block (e.g. `within: ingress` to mean "one ingress rule that is
  both port 22 and open to the world", not "port 22 in one rule, 0.0.0.0/0 in another").

Every check needs a test in `tests/test_checks.py` with a snippet that triggers it and one that
doesn't — `test_every_check_file_has_a_test` fails otherwise.

## Disclaimer

`nis2scan` supports compliance work; it does not certify compliance. NIS2 obligations depend on national transposition and organizational measures beyond infrastructure code. Use the gap report as an engineering input, not a legal assessment.

## License

MIT

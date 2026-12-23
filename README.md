<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/case-overview-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="diagrams/case-overview-light.svg">
  <img alt="SOC lab 02: Phishing Email Analysis and Investigation, completed controlled training case" src="diagrams/case-overview-light.svg" width="100%">
</picture>

# Phishing Email Analysis & Investigation

## 1. Project introduction

**SOC-LAB-002 | Email security | 23 December 2026**

A documented investigation of an account-verification email received in Gmail during a controlled phishing exercise. The project combines evidence-led email triage with a small offline Python inspector.

[Full investigation report](report/findings.md) · [Evidence index](screenshots/README.md) · [Indicator register](report/indicators.csv) · [Offline inspection script](scripts/inspect_email.py)

## 2. Executive summary

> [!IMPORTANT]
> **Disposition: simulated phishing.** Gmail recorded SPF, DKIM and DMARC as passing. The authenticated sender domain differs from the claimed Northstar identity, and the verification request uses a reserved `.test` URL.

| Item | Summary |
| --- | --- |
| Scenario | Unusual sign-in activity notification |
| Evidence | One delivered training email, EML export and Gmail screenshot |
| Scope | Sender identity, authentication headers, URL and MIME review |
| Environment | Controlled training case; low severity |
| Impact | No actual compromise established |

## 3. Key findings

| Evidence area | Observation | Interpretation |
| --- | --- | --- |
| Sender | Northstar &lt;`mailer@newisty[.]cfd`&gt; | Display name differs from authenticated provider domain |
| Reply-To | Absent | No separate reply destination found |
| SPF | **PASS** | Gmail recorded a permitted sending relay |
| DKIM | **PASS** | Gmail recorded signature verification; local body hash matched |
| DMARC | **PASS** | Recorded sender domains align with From |
| URL | `hxxps://secure[.]northstarid[.]test/account/verify` | Reserved test-domain verification lure |
| Attachments | None | No attachment-based threat observed in the primary case |

All authentication checks passed, but that does not verify brand ownership or safe intent. Triage should correlate technical authentication with sender identity, content and requested action.

## 4. Investigation workflow

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/workflow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="diagrams/workflow-light.svg">
  <img alt="Preserve email evidence, inspect sender and authentication headers, correlate content and links, decide SOC disposition" src="diagrams/workflow-light.svg" width="100%">
</picture>

## 5. Evidence screenshots

### E01 · Received email

The received message displays a Northstar security notification, verification URL and a separate sender-service disclosure.

[![Gmail message, cropped and redacted](screenshots/01-email-redacted.png)](screenshots/01-email-redacted.png)

### E02–E03 · Authentication and body integrity

Gmail's recorded results were extracted from the original EML. Python separately recomputed the DKIM body hash and found a match. This is a local body-integrity check, not fresh DNS or full signature verification.

[![Actual offline authentication output, rendered for readability](screenshots/02-authentication-results.png)](screenshots/02-authentication-results.png)

[Selected original headers](evidence/header-extract.txt) · [Full analysis output](evidence/inspection-output.txt)

### E04 · Content and URL inspection

The message uses a generic greeting and a sign-in warning to prompt account verification. The decoded body identifies the sender service separately from the claimed brand.

[![Decoded and defanged body and HTML link observations](screenshots/03-content-and-links.png)](screenshots/03-content-and-links.png)

## 6. Analyst verdict

- **Classification:** controlled phishing simulation; authentic sender service, fictional claimed brand.
- **Authentication failures:** none observed in the primary case.
- **Impact:** no confirmed credential disclosure, malicious landing page or compromise.
- **Recommended response in a real case:** preserve the message, avoid interaction, confirm account activity through an official route, report according to policy and escalate based on evidence of impact.

## 7. Python automation

The offline inspector uses Python's standard library to summarize message headers, recorded authentication results, MIME parts, attachment hashes and defanged URLs. It does not make network requests, resolve DNS, open URLs or verify DKIM with a public key.

The [synthetic sample](samples/synthetic-phishing.eml) demonstrates mixed-case HTTPS URL handling and attachment hashing. Attachment hashes are calculated from decoded payloads; attachments are not extracted to disk.

Example output from that synthetic sample (illustrative, not original case findings):

```text
Date (UTC): 2026-12-23T10:00:00+00:00
RECEIVER AUTHENTICATION  |  mx.google.com
Expected exactly one matching header; investigate manually.
MIME AND URL REVIEW
Attachments: 1
Attachment SHA-256 (training-note.txt): 2e22588827339c337eafc43f46fc10e737befc3659bfadd399eaa6b87e77d8b5
hxxps://portal[.]example[.]test/review
No network requests or live link interaction performed.
```

## 8. Installation and usage

### Prerequisites

- Python 3.10 or later
- No third-party packages

Run these commands from the project root:

```text
python --version
python scripts/inspect_email.py samples/synthetic-phishing.eml
python scripts/inspect_email.py samples/soc-lab-002-sanitized.eml
```

The [sanitized SOC-LAB-002 sample](samples/soc-lab-002-sanitized.eml) is a redacted derivative for repeatable offline inspection. Its receiver authentication results are historical values from the case, not fresh checks.

The [simulated authentication-failure sample](samples/simulated-auth-failures.eml) is separate from the real evidence. Its SPF, DKIM and DMARC failures are invented training values, not live tests or findings from the investigation:

```text
python scripts/inspect_email.py samples/simulated-auth-failures.eml
```

The inspector uses color in a supported terminal; pass `--no-color` to disable it. Redirected output contains no ANSI color codes. On read or parse errors, it exits with an error rather than presenting a successful analysis.

## 9. Testing

Run the unit tests from the project root:

```text
python -m unittest discover -s tests -v
```

GitHub Actions runs the tests on Python 3.10 and 3.13 for pushes and pull requests.

## 10. Limitations and references

### Scope and investigation coverage

This portfolio currently centers on one primary controlled investigation. Synthetic fixtures demonstrate selected parser behaviors; they are not additional real-world investigations.

| Investigation scenario | Current coverage |
| --- | --- |
| Brand impersonation | Demonstrated in the primary controlled case |
| Authentication-passing phishing simulation | Demonstrated in the primary controlled case |
| Authentication failure | Synthetic sample only; values are invented |
| Suspicious attachment investigation | Basic hashing only; no malware analysis. The primary case has no attachment |
| Business email compromise (BEC) | Not covered |
| Legitimate email false-positive analysis | Not covered |

Broader portfolio coverage would require additional, clearly labeled investigations. The sanitized case's authentication results are historical receiver observations; no current SPF/DKIM/DMARC DNS checks were performed. The local DKIM body-hash match is not full signature verification. No link was followed, and no landing-page behavior, credential collection, malware or exfiltration was tested.

The original source message is kept locally as `private/SOC-LAB-002-original.eml` and excluded by `.gitignore`; do not force-add it to a public repository.

### References

- [Google: Gmail email authentication](https://support.google.com/mail/answer/180707)
- [RFC 8601: Authentication-Results](https://datatracker.ietf.org/doc/html/rfc8601)
- [RFC 6376: DKIM](https://datatracker.ietf.org/doc/html/rfc6376)
- [IANA: Reserved .test domain](https://www.iana.org/domains/root/db/test)
- [Reference case structure](https://github.com/amritaa1603/Phishing-Email-Analysis)

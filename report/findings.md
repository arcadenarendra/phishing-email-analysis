# Investigation report | SOC-LAB-002

[Back to README](../README.md) · [Evidence index](../screenshots/README.md) · [Indicator register](indicators.csv)

## 1. Case summary

| Field | Value |
| --- | --- |
| Case | SOC-LAB-002 |
| Date | 23 December 2026 |
| Scope | One controlled self-delivered training message |
| Category | Email phishing triage / account-verification lure |
| Disposition | True positive for simulated phishing characteristics |
| Severity | Low in this controlled test; production severity depends on interaction and impact |
| Confidence | High in training classification and recorded header results |
| Status | Investigation documented; no compromise established |

A simulated Northstar account-security message was received in Gmail on 23 December 2026. The email requested review of an unfamiliar sign-in via a reserved `.test` address. The investigation correlated the received message, original EML headers, receiver authentication results and decoded content through static inspection.

## 2. Evidence preservation

- Original export: `private/SOC-LAB-002-original.eml` (6,434 bytes). This private source file is excluded from Git; use the sanitized sample for reproducible public analysis.
- SHA-256: `3442a32ceb7d77133d30bf826a09e96d7714b0f0eee38ec3fda6aa4109b5fadc`.
- Evidence [E01](../screenshots/01-email-redacted.png) captures the complete received message, including the service disclosure.
- [E02](../evidence/header-extract.txt) is a selected, defanged header excerpt rather than a modified EML.
- [E03](../evidence/inspection-output.txt) contains the offline parser output from the original EML.
- The original EML is retained locally as the source artifact and must not be force-added to a public repository.

## 3. Header and identity analysis

| Field | Observation | Meaning |
| --- | --- | --- |
| Display name | Northstar | User-visible label, not authenticated brand ownership |
| From | `mailer@newisty[.]cfd` | Actual stated sender domain differs from fictional Northstar branding |
| Return-Path | `mailer@newisty[.]cfd` | Matches From; no observed envelope-domain discrepancy |
| Reply-To | Not present | No separate reply destination to investigate |
| Subject | Unusual sign-in activity detected | Security-themed prompt |
| Sender-side date | 04:41:23 UTC | Parsed from Date header; sender supplied |
| Receiver entry | 04:41:25 UTC | Gmail-facing relay recorded in Received header |
| Final Gmail receipt | 04:41:26 UTC / 10:11:26 IST | Consistent with the inbox screenshot |
| MIME | multipart/alternative, text/plain + text/html | Same content offered in two formats; no attachments found |

The receiver-facing SMTP relay was `concepcin[.]gateway[.]enmail[.]co` at `213[.]5[.]176[.]196`; the Gmail header records TLS 1.3 transport. This is a sending relay, not evidence of individual attribution. Another upstream timestamp is 04:40:13 UTC, earlier than the sender Date; upstream clocks can differ. The timestamp discrepancy prevents reliable end-to-end latency calculation, and the relay headers do not establish individual attribution.

The full message also contains a provider disclosure stating that it was sent through an anonymous email tool. The disclosure appears in both the decoded body and the Gmail screenshot. It corroborates the separate sender-service identity in this controlled test. No independent provider reputation or ownership finding is claimed.

## 4. Authentication results

Source: Gmail's receiver-stamped `Authentication-Results: mx.google.com` and `Received-SPF`; ARC authentication results repeat the same three pass values. These are recorded historical results, not fresh DNS tests. The matching relay header and Gmail export context support use of this receiver-side evidence.

| Control | Actual result | Evidence and interpretation |
| --- | --- | --- |
| SPF | PASS | Gmail recorded `smtp.mailfrom=mailer@newisty[.]cfd` and permitted relay IP `213[.]5[.]176[.]196`. SPF checks whether the sending host is permitted for the envelope identity. |
| DKIM | PASS | Receiver records `header.i=@newisty[.]cfd`, selector `default`; signature declares `d=newisty[.]cfd`. The receiving server reported valid signature verification for that domain. |
| DMARC | PASS | Header From is `newisty[.]cfd`, matching the SPF and DKIM domains. Recorded `p=NONE sp=NONE dis=NONE`. The domain's reported policy is monitoring rather than an enforcement request; policy none is not a DMARC failure. |

**Authentication failures observed: zero.**

### Independent local check of DKIM body integrity

The original EML was parsed byte-for-byte. Its DKIM signature uses RSA-SHA256 and relaxed/relaxed canonicalization. The local parser independently computed the relaxed body SHA-256 hash and Base64-encoded it:

- Declared `bh`: `jL7cVBu7hv1B5xpDEDEOM0jmADpRXZS6BWfnKegeN88=`
- Computed `bh`: `jL7cVBu7hv1B5xpDEDEOM0jmADpRXZS6BWfnKegeN88=`
- Result: **MATCH**

This supports body consistency with the declared hash, not independent public-key verification of the complete DKIM signature. No current SPF/DKIM/DMARC DNS records were queried. The receiving server's recorded pass is separate from this local check.

[View authentication evidence](../screenshots/02-authentication-results.png) · [Text output](../evidence/inspection-output.txt)

## 5. Content and URL review

The message used a generic greeting, an unfamiliar sign-in claim and a request to review activity. The displayed verification address is:

`hxxps://secure[.]northstarid[.]test/account/verify`

- The destination's reserved `.test` suffix is intended for testing; it is not delegated in public DNS.
- The URL host differs from the authenticated sender domain; a mismatch is a triage signal, not conclusive proof in isolation.
- The raw HTML stores the lure as plain text, not an explicit anchor; Gmail displays it as a clickable link. No hidden alternative target for the lure was found in the supplied HTML.
- The two other unique URLs are in the provider's disclosure footer (sender-tool reference and abuse-contact route), not the account verification lure. They are recorded separately, not classified as malicious.
- No attachments were found. No link was followed; no landing-page behavior, credential collection, malware or exfiltration was tested.

## 6. SOC disposition and response

**Classification:** Controlled phishing simulation, suspicious characteristics confirmed. All three authentication mechanisms passed because they established the sender-service domain, not the authenticity of the fictional Northstar claim.

**Recommended real-world response:** Preserve the original message, avoid interaction, confirm the alleged account activity via a known official channel, report/quarantine a suspicious message according to policy, and review mailbox/identity telemetry for related delivery or user interaction. Escalate if evidence of real credential submission, malicious destination, broad delivery or suspicious sign-in emerges. If credentials were exposed, follow the organization's credential reset and session revocation procedure.

**Case closure:** One controlled message reviewed. No real compromise, live phishing endpoint or recipient interaction was established. No domain-wide production block is recommended on these data alone.

## References

- [Google: Check whether Gmail messages are authenticated](https://support.google.com/mail/answer/180707)
- [RFC 8601: Authentication-Results](https://datatracker.ietf.org/doc/html/rfc8601)
- [RFC 7208: Sender Policy Framework](https://datatracker.ietf.org/doc/html/rfc7208)
- [RFC 6376: DomainKeys Identified Mail](https://datatracker.ietf.org/doc/html/rfc6376)
- [IANA: Reserved .test top-level domain](https://www.iana.org/domains/root/db/test)

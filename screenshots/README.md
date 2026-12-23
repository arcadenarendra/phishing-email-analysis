# Evidence index

[Back to README](../README.md) · [Full report](../report/findings.md)

| ID | Artifact | Source and purpose |
| --- | --- | --- |
| E01 | [Gmail message](01-email-redacted.png) | Received Gmail message, including sender-service footer; recipient masked. |
| E02 | [Header extract](../evidence/header-extract.txt) | Selected fields from the original EML, defanged and stripped of private identifiers. |
| E03 | [Authentication results](02-authentication-results.png) · [Full output](../evidence/inspection-output.txt) | Visual rendering of actual Python output from the EML: all three pass and DKIM body hash matches.  |
| E04 | [Content and URL evidence](03-content-and-links.png) · [Decoded text](../evidence/body-extract.txt) | Visual rendering of decoded text and HTML link observations; no link opened. |

E03 and E04 visualize the extracted text evidence. Public evidence omits mailbox identifiers; URLs and infrastructure indicators are defanged in text artifacts.

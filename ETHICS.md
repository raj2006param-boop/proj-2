# Ethical Usage Policy — S3-OSINT-Probe

## What this tool does

S3-OSINT-Probe performs **passive, unauthenticated reconnaissance** only:

1. It queries Shodan's public index (data Shodan already collected) for infrastructure clues.
2. It sends unauthenticated HTTP GET requests to S3 virtual-hosted URLs and reads the HTTP status code.
3. If a bucket returns `200 OK`, the bucket listing is *already publicly accessible to anyone on the internet* — this tool does not exploit any vulnerability to reach it.

The tool does **not**:
- Download, copy, or exfiltrate any files or object content.
- Authenticate with any AWS credentials.
- Modify any resource.
- Attempt to bypass any access control.

## Legal boundaries

| Allowed | NOT allowed |
|---|---|
| Testing buckets you own or manage | Testing any org without explicit written permission |
| Bug bounty targets within scope | Accessing file *content* even from a public listing |
| Academic / CTF environments | Sharing findings publicly before responsible disclosure |
| Verifying your own security posture | Automated mass-scanning of arbitrary domains |

## If you find a public bucket that is not yours

1. **Stop.** Do not read, download, or screenshot object content.
2. **Record only the bucket name and URL** — not what it contains.
3. Contact the organisation via their security disclosure channel (check for a `security.txt` at `/.well-known/security.txt`).
4. Allow a reasonable remediation window (90 days standard) before any public disclosure.
5. Follow the Coordinated Vulnerability Disclosure (CVD) process.

## Relevant laws (non-exhaustive)

- **India:** IT Act 2000, Section 43 (unauthorised access), Section 66 (computer-related offences)
- **US:** Computer Fraud and Abuse Act (CFAA)
- **EU:** Directive on Attacks Against Information Systems (2013/40/EU)
- **UK:** Computer Misuse Act 1990

Ignorance of access controls is not a legal defence. If the bucket exists but listing returns 403, it is private — move on.

## Responsible disclosure template

```
Subject: Responsible Disclosure — Publicly Accessible S3 Bucket

Hi [Security Team],

I am a security researcher. While conducting authorised research I identified
an S3 bucket associated with your organisation that appears to be publicly
listable:

  Bucket URL: https://<bucket>.s3.amazonaws.com/

I have not accessed any file content. I am reporting this in accordance with
coordinated vulnerability disclosure best practices.

Please acknowledge receipt so we can agree on a remediation timeline.

[Your name / contact]
```

# S3-OSINT-Probe

A Python-based OSINT tool for researching AWS S3 bucket exposure through passive, unauthenticated checks.

## Purpose

This project was built to understand how cloud storage misconfigurations can be identified during security research.

The tool does not exploit systems or access unauthorized data. It only performs safe checks against publicly accessible S3 endpoints.

## Features

- Domain-based S3 bucket discovery
- Optional Shodan API integration
- S3 bucket existence checking
- Public/private status detection
- AWS region detection
- JSON report generation
- Ethical usage guidelines

## Technology Stack

- Python 3.12
- Requests
- Shodan API
- AWS S3 HTTP endpoints
- Rich terminal output

## Demo Test

Tested against:

`flaws.cloud` (AWS security training environment)

Command:

```bash
python probe.py -d flaws.cloud
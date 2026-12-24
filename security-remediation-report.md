# Trivy automatic remediation report

Only HIGH and CRITICAL findings are included.
Secret values and source-code excerpts are intentionally excluded.

## Summary

- Dependency vulnerabilities: 27
- Misconfigurations: 3
- Secret findings: 0
- Automatic corrections applied: 11

## Corrections applied

- Updated Python dependency cryptography to 49.0.0 in requirements.txt
- Updated Python dependency cryptography to 48.0.1 in requirements.txt
- Updated Python dependency cryptography to 49.0.0 in requirements.txt
- Updated Python dependency paramiko to 3.4.0 in requirements.txt
- Updated Python dependency paramiko to 5.0.0 in requirements.txt
- Updated Python dependency pymongo to 4.18.3 in requirements.txt
- Updated Python dependency pymongo to 4.18.2 in requirements.txt
- Updated Python dependency pymongo to 4.6.3 in requirements.txt
- Updated Python dependency pymongo to 4.18.1 in requirements.txt
- Updated Python dependency pymongo to 4.18.2 in requirements.txt
- Updated Python dependency pymongo to 4.18.3 in requirements.txt

## Dependency vulnerabilities

- **CVE-2026-15307** — Django: 4.2.30 → 5.2.17, 6.0.8 (HIGH); adminui/requirements.txt
- **CVE-2026-114582** — Django: 4.2.30 → 5.2.19, 6.0.10, 6.1.3 (MEDIUM); adminui/requirements.txt
- **CVE-2026-15830** — Django: 4.2.30 → 5.2.17, 6.0.8, 6.1.1 (MEDIUM); adminui/requirements.txt
- **CVE-2026-53877** — Django: 4.2.30 → 5.2.16, 6.0.7 (MEDIUM); adminui/requirements.txt
- **CVE-2026-53878** — Django: 4.2.30 → 5.2.16, 6.0.7 (MEDIUM); adminui/requirements.txt
- **CVE-2026-77050** — Django: 4.2.30 → 5.2.18, 6.0.9, 6.1.2 (MEDIUM); adminui/requirements.txt
- **CVE-2026-84429** — Django: 4.2.30 → 5.2.18, 6.0.9, 6.1.2 (MEDIUM); adminui/requirements.txt
- **CVE-2026-87890** — Django: 4.2.30 → 5.2.18, 6.0.9, 6.1.2 (MEDIUM); adminui/requirements.txt
- **CVE-2026-87975** — Django: 4.2.30 → 5.2.18, 6.0.9, 6.1.2 (MEDIUM); adminui/requirements.txt
- **CVE-2026-113593** — Django: 4.2.30 → 5.2.19, 6.0.10, 6.1.3 (LOW); adminui/requirements.txt
- **CVE-2026-48587** — Django: 4.2.30 → 5.2.15, 6.0.6 (LOW); adminui/requirements.txt
- **CVE-2026-48588** — Django: 4.2.30 → 5.2.16, 6.0.7 (LOW); adminui/requirements.txt
- **CVE-2026-6873** — Django: 4.2.30 → 5.2.15, 6.0.6 (LOW); adminui/requirements.txt
- **CVE-2026-8404** — Django: 4.2.30 → 5.2.15, 6.0.6 (LOW); adminui/requirements.txt
- **CVE-2026-69247** — cryptography: 46.0.7 → 50.0.0 (HIGH); adminui/requirements.txt
- **CVE-2026-69249** — cryptography: 46.0.7 → 49.0.0 (HIGH); adminui/requirements.txt
- **GHSA-537c-gmf6-5ccf** — cryptography: 46.0.7 → 48.0.1 (HIGH); adminui/requirements.txt
- **CVE-2026-69248** — cryptography: 46.0.7 → 49.0.0 (MEDIUM); adminui/requirements.txt
- **CVE-2023-48795** — paramiko: 2.7.2 → 3.4.0 (MEDIUM); adminui/requirements.txt
- **CVE-2026-44405** — paramiko: 2.7.2 → 5.0.0 (LOW); adminui/requirements.txt
- **CVE-2026-106435** — pymongo: 4.0.1 → 4.18.3 (HIGH); adminui/requirements.txt
- **CVE-2026-96748** — pymongo: 4.0.1 → 4.18.2 (HIGH); adminui/requirements.txt
- **CVE-2026-96749** — pymongo: 4.0.1 → 4.18.2 (HIGH); adminui/requirements.txt
- **CVE-2024-5629** — pymongo: 4.0.1 → 4.6.3 (MEDIUM); adminui/requirements.txt
- **CVE-2026-88029** — pymongo: 4.0.1 → 4.18.1 (MEDIUM); adminui/requirements.txt
- **CVE-2026-96747** — pymongo: 4.0.1 → 4.18.2 (MEDIUM); adminui/requirements.txt
- **CVE-2026-106435** — pymongo: 4.18.2 → 4.18.3 (HIGH); requirements.txt

## Misconfigurations

- **DS-0002** — Image user should not be 'root' (HIGH); Dockerfile, line unknown
- **DS-0026** — No HEALTHCHECK defined (LOW); Dockerfile, line unknown
- **DS-0026** — No HEALTHCHECK defined (LOW); adminui/Dockerfile, line unknown

## Secret findings

- None.

## Review notes

- Dependency updates must be tested for compatibility.
- Only explicitly implemented misconfiguration fixes are applied.
- Secret findings require credential rotation.
- Review all changes before merging this pull request.


## Automatic merge policy

Automatic merging after 7 calendar days.

<!-- trivy-merge-delay-days: 7 -->

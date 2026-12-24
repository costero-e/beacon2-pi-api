
#!/usr/bin/env python3

import argparse
import json
import os
import re
from pathlib import Path
from cryptography.fernet import Fernet


# --------------------------------------------------
# Safe text handling
# --------------------------------------------------

def safe_text(value, limit=250):
    """
    Return sanitized text for reports.
    Never use this function to process actual credentials.
    """
    if value is None:
        return "Unknown"

    text = str(value)
    text = re.sub(r"[\r\n\t]+", " ", text)
    text = re.sub(r"[\x00-\x1f\x7f]", "", text)

    return text[:limit]


def _load_report_encryption_key():
    key = os.environ.get("TRIVY_REPORT_KEY")
    if not key:
        raise SystemExit(
            "ERROR: TRIVY_REPORT_KEY is not set. "
            "Provide a Fernet key to encrypt the output report."
        )
    return key.encode("utf-8")


def load_json(path):
    with open(path, encoding="utf-8") as file:
        return json.load(file)


# --------------------------------------------------
# Python dependency remediation
# --------------------------------------------------

def update_requirements(finding):
    package = finding.get("PkgName", "")
    fixed = finding.get("FixedVersion", "")

    if not package or not fixed:
        return False

    path = Path("requirements.txt")

    if not path.exists():
        return False

    lines = path.read_text(
        encoding="utf-8"
    ).splitlines()

    changed = False
    output = []

    for line in lines:

        # Only support simple package declarations.
        match = re.match(
            r"^(\s*)([A-Za-z0-9_.-]+)(\[[^\]]+\])?"
            r"(\s*)(.*)$",
            line
        )

        if not match:
            output.append(line)
            continue

        indent, name, extras, spacing, remainder = match.groups()

        if name.lower() != package.lower():
            output.append(line)
            continue

        # Do not rewrite environment markers, URLs,
        # editable installs, or complex constraints.
        if (
            "@" in remainder
            or ";" in remainder
            or "#" in remainder
            or "," in remainder
        ):
            output.append(line)
            continue

        if remainder.strip() and not re.match(
            r"^(==|===|>=|<=|~=|!=|>|<)",
            remainder.strip()
        ):
            output.append(line)
            continue

        output.append(
            f"{indent}{name}{extras or ''}=={fixed}"
        )

        changed = True

    if changed:
        path.write_text(
            "\n".join(output) + "\n",
            encoding="utf-8"
        )

    return changed


# --------------------------------------------------
# npm dependency remediation
# --------------------------------------------------

def update_npm(finding):
    package = finding.get("PkgName", "")
    fixed = finding.get("FixedVersion", "")

    if not package or not fixed:
        return False

    path = Path("adminui/package.json")

    if not path.exists():
        return False

    data = load_json(path)
    changed = False

    for section in (
        "dependencies",
        "devDependencies",
        "optionalDependencies"
    ):
        dependencies = data.get(section, {})

        if package in dependencies:
            dependencies[package] = fixed
            changed = True

    if changed:
        path.write_text(
            json.dumps(data, indent=2) + "\n",
            encoding="utf-8"
        )

    return changed


# --------------------------------------------------
# Approved remediation rules
# --------------------------------------------------

def apply_rules(findings, rules):

    applied = []

    for category, items in findings.items():

        for finding in items:

            finding_id = (
                finding.get("VulnerabilityID")
                or finding.get("RuleID")
                or finding.get("ID")
                or ""
            )

            for rule in rules:

                if rule.get("category") != category:
                    continue

                if rule.get("id") != finding_id:
                    continue

                if category == "secrets":
                    if not rule.get("secret_remediation", False):
                        continue

                file_path = Path(rule["file"])

                if not file_path.exists():
                    continue

                original = file_path.read_text(
                    encoding="utf-8"
                )

                updated, count = re.subn(
                    rule["pattern"],
                    rule["replacement"],
                    original,
                    count=rule.get("count", 1)
                )

                if count > 0:

                    file_path.write_text(
                        updated,
                        encoding="utf-8"
                    )

                    applied.append(
                        f"{category}: {finding_id} "
                        f"in {file_path}"
                    )

                    break

    return applied


# --------------------------------------------------
# Trivy result parsing
# --------------------------------------------------

def parse_findings(report):

    findings = {
        "vulnerabilities": [],
        "misconfigurations": [],
        "secrets": []
    }

    for result in report.get("Results", []):

        target = safe_text(result.get("Target", "Unknown"))

        # Vulnerabilities
        for item in result.get("Vulnerabilities", []):

            findings["vulnerabilities"].append({
                "VulnerabilityID": safe_text(
                    item.get("VulnerabilityID")
                ),
                "PkgName": safe_text(item.get("PkgName")),
                "InstalledVersion": safe_text(
                    item.get("InstalledVersion")
                ),
                "FixedVersion": safe_text(
                    item.get("FixedVersion")
                ),
                "Severity": safe_text(item.get("Severity")),
                "Target": target
            })

        # Misconfigurations
        for item in result.get("Misconfigurations", []):

            findings["misconfigurations"].append({
                "ID": safe_text(item.get("ID")),
                "Title": safe_text(item.get("Title")),
                "Severity": safe_text(item.get("Severity")),
                "Target": target
            })

        # Secrets: explicitly exclude Match, Code,
        # Secret, and other potentially sensitive fields.
        for item in result.get("Secrets", []):

            findings["secrets"].append({
                "RuleID": safe_text(item.get("RuleID")),
                "Severity": safe_text(item.get("Severity")),
                "Target": target,
                "StartLine": item.get("StartLine"),
                "EndLine": item.get("EndLine")
            })

    return findings


# --------------------------------------------------
# Markdown report
# --------------------------------------------------

def generate_report(findings, applied, output):

    total = sum(
        len(items)
        for items in findings.values()
    )

    lines = [
        "# Trivy Automatic Remediation Report",
        "",
        f"Total HIGH/CRITICAL findings: {total}",
        "",
        "## Vulnerabilities",
        ""
    ]

    for item in findings["vulnerabilities"]:

        lines.append(
            f"- **{safe_text(item['VulnerabilityID'])}** "
            f"| Package: {safe_text(item['PkgName'])} "
            f"| Installed: {safe_text(item['InstalledVersion'])} "
            f"| Fixed: {safe_text(item['FixedVersion'])} "
            f"| Severity: {safe_text(item['Severity'])} "
            f"| File: `{safe_text(item['Target'])}`"
        )

    lines.extend([
        "",
        "## Misconfigurations",
        ""
    ])

    for item in findings["misconfigurations"]:

        lines.append(
            f"- **{safe_text(item['ID'])}** "
            f"| {safe_text(item['Title'])} "
            f"| Severity: {safe_text(item['Severity'])} "
            f"| File: `{safe_text(item['Target'])}`"
        )

    lines.extend([
        "",
        "## Secret Findings",
        "",
        "Secret values are intentionally excluded from this report.",
        ""
    ])

    for item in findings["secrets"]:

        lines.append(
            f"- Rule: **{safe_text(item['RuleID'])}** "
            f"| Severity: {safe_text(item['Severity'])} "
            f"| File: `{safe_text(item['Target'])}` "
            f"| Line: {item['StartLine'] or 'Unknown'}"
        )

    lines.extend([
        "",
        "## Automatic Changes Applied",
        ""
    ])

    if applied:

        for change in applied:
            lines.append(f"- {safe_text(change)}")

    else:
        lines.append("No automatic changes were applied.")

    lines.extend([
        "",
        "## Security Recommendations",
        "",
        "- Rotate all exposed credentials.",
        "- Store replacement credentials in GitHub Secrets.",
        "- Review all dependency upgrades.",
        "- Review all configuration changes.",
        "- Verify that findings are resolved before merging.",
        "- Check Git history for previously committed secrets.",
        "",
        "## Important",
        "",
        "This PR is automatically generated. "
        "A finding is not considered resolved merely because "
        "a remediation change was attempted."
    ])

    report_text = "\n".join(lines) + "\n"

    key = _load_report_encryption_key()
    encrypted_report = Fernet(key).encrypt(
        report_text.encode("utf-8")
    )

    Path(output).write_bytes(encrypted_report)


# --------------------------------------------------
# Main
# --------------------------------------------------

def main():

    parser = argparse.ArgumentParser(
        description="Free Trivy automatic remediation"
    )

    parser.add_argument(
        "--report",
        required=True
    )

    parser.add_argument(
        "--rules",
        required=True
    )

    parser.add_argument(
        "--output",
        required=True
    )

    args = parser.parse_args()

    report_path = Path(args.report)
    rules_path = Path(args.rules)

    if not report_path.exists():
        raise SystemExit(
            "ERROR: Trivy JSON report does not exist."
        )

    if not rules_path.exists():
        raise SystemExit(
            "ERROR: Remediation rules file does not exist."
        )

    report = load_json(report_path)
    rules = load_json(rules_path)

    findings = parse_findings(report)

    total = sum(
        len(items)
        for items in findings.values()
    )

    print(f"Total findings: {total}")

    if total == 0:
        print("No HIGH or CRITICAL findings.")
        return

    applied = []

    # Dependency updates
    for item in findings["vulnerabilities"]:

        changed = False

        if item["FixedVersion"] == "Unknown":
            continue

        if item["Target"].endswith("requirements.txt"):
            changed = update_requirements(item)

        elif item["Target"].endswith("package-lock.json"):
            # package-lock is generated from package.json.
            # Do not edit the lockfile directly.
            changed = False

        elif item["Target"].endswith("package.json"):
            changed = update_npm(item)

        if changed:
            applied.append(
                f"Dependency update: {item['PkgName']} "
                f"to {item['FixedVersion']}"
            )

    # Approved configuration and secret rules
    rule_changes = apply_rules(
        findings,
        rules
    )

    applied.extend(rule_changes)

    # Generate report
    generate_report(
        findings,
        applied,
        args.output
    )

    print(f"Automatic changes: {len(applied)}")

    print(
        f"Unresolved findings: "
        f"{total - len(applied)} (approximate; "
        "changes may address multiple findings)"
    )

    print(f"Report written to: {args.output}")


if __name__ == "__main__":
    main()

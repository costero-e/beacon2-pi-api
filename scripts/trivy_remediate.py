#!/usr/bin/env python3

import argparse
import json
import re
from pathlib import Path


def normalize_package(name):
    """Normalize Python package names for matching."""
    return re.sub(r"[-_.]+", "-", name).lower()


def safe_text(value, limit=300):
    """Keep report text short and remove control characters."""
    text = str(value or "")
    text = re.sub(r"[\x00-\x1f\x7f]", " ", text)
    return text[:limit]


def load_report(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def get_findings(report):
    vulnerabilities = []
    misconfigurations = []
    secrets = []

    for result in report.get("Results", []):
        target = result.get("Target", "unknown")
        target = safe_text(target, 500)

        for item in result.get("Vulnerabilities", []) or []:
            vulnerabilities.append({
                "id": safe_text(item.get("VulnerabilityID")),
                "package": safe_text(item.get("PkgName")),
                "installed": safe_text(item.get("InstalledVersion")),
                "fixed": safe_text(item.get("FixedVersion")),
                "severity": safe_text(item.get("Severity")),
                "target": target,
            })

        for item in result.get("Misconfigurations", []) or []:
            misconfigurations.append({
                "id": safe_text(item.get("ID")),
                "title": safe_text(item.get("Title")),
                "severity": safe_text(item.get("Severity")),
                "target": target,
                "line": item.get("CauseMetadata", {}).get("StartLine"),
            })

        for item in result.get("Secrets", []) or []:
            # Intentionally do not copy Match, Code, Secret, or other
            # fields that might contain the detected credential.
            secrets.append({
                "id": safe_text(item.get("RuleID")),
                "severity": safe_text(item.get("Severity")),
                "target": target,
                "line": item.get("StartLine"),
            })

    return vulnerabilities, misconfigurations, secrets


def first_fixed_version(value):
    """Extract a simple version from Trivy's FixedVersion field."""
    if not value:
        return None

    match = re.search(r"\d+(?:\.\d+)+(?:[-+._a-zA-Z0-9]*)?", value)
    return match.group(0) if match else None


def update_requirements(vulnerabilities):
    """Update simple pinned or ranged requirements in requirements.txt."""
    path = Path("requirements.txt")

    if not path.exists():
        return []

    lines = path.read_text(encoding="utf-8").splitlines()
    changes = []

    for finding in vulnerabilities:
        package = finding["package"]
        fixed = first_fixed_version(finding["fixed"])

        if not package or not fixed:
            continue

        wanted = normalize_package(package)

        for index, line in enumerate(lines):
            # Skip comments, URLs, editable installs, and complex entries.
            if not line.strip() or line.lstrip().startswith(("#", "-", "git+")):
                continue

            match = re.match(
                r"^(\s*)([A-Za-z0-9_.-]+)(\[[^\]]+\])?\s*(?:[<>=!~].*)?(\s*(?:#.*)?)$",
                line,
            )

            if not match:
                continue

            current_name = normalize_package(match.group(2))

            if current_name != wanted:
                continue

            extras = match.group(3) or ""
            comment = match.group(4) or ""
            replacement = f"{match.group(1)}{match.group(2)}{extras}=={fixed}{comment}"

            if replacement != line:
                lines[index] = replacement
                changes.append(
                    f"Updated Python dependency {package} to {fixed} in requirements.txt"
                )

            break

    if changes:
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return changes


def update_npm_dependencies(vulnerabilities):
    """Update matching direct dependencies in adminui/package.json."""
    path = Path("adminui/package.json")

    if not path.exists():
        return []

    try:
        package_data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []

    changes = []

    for finding in vulnerabilities:
        package = finding["package"]
        fixed = first_fixed_version(finding["fixed"])

        if not package or not fixed:
            continue

        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            dependencies = package_data.get(section, {})

            if package not in dependencies:
                continue

            old_version = dependencies[package]
            new_version = f"^{fixed}"

            if old_version != new_version:
                dependencies[package] = new_version
                changes.append(
                    f"Updated npm dependency {package} to {new_version} "
                    f"in adminui/package.json"
                )

    if changes:
        path.write_text(
            json.dumps(package_data, indent=2) + "\n",
            encoding="utf-8",
        )

    return changes


def apply_file_replacement_rules(findings, rules):
    """
    Apply only explicitly configured literal replacements.

    Rule format:
    {
      "rule_id": "RULE-ID",
      "file": "Dockerfile",
      "search": "insecure setting",
      "replace": "safer setting",
      "max_replacements": 1
    }

    Do not put actual secret values in this rules file.
    """
    changes = []
    all_findings = findings["misconfigurations"] + findings["secrets"]

    for rule in rules.get("replacements", []):
        rule_id = rule.get("rule_id")
        filename = rule.get("file")
        search_text = rule.get("search")
        replacement = rule.get("replace")
        max_replacements = rule.get("max_replacements", 1)

        if not all([rule_id, filename, search_text, replacement]):
            continue

        if not isinstance(max_replacements, int) or max_replacements < 1:
            continue

        matched = any(
            finding["id"] == rule_id
            and (
                finding["target"] == filename
                or finding["target"].endswith("/" + filename)
            )
            for finding in all_findings
        )

        if not matched:
            continue

        path = Path(filename)

        if not path.is_file():
            continue

        original = path.read_text(encoding="utf-8")

        if search_text not in original:
            continue

        updated = original.replace(
            search_text,
            replacement,
            max_replacements,
        )

        if updated != original:
            path.write_text(updated, encoding="utf-8")
            changes.append(
                f"Applied configured remediation for {rule_id} in {filename}"
            )

    return changes


def write_report(
    output,
    vulnerabilities,
    misconfigurations,
    secrets,
    changes,
):
    lines = [
        "# Trivy automatic remediation report",
        "",
        "This report contains finding metadata only. Detected secret values "
        "are deliberately excluded.",
        "",
        "## Summary",
        "",
        f"- Vulnerability findings: {len(vulnerabilities)}",
        f"- Misconfiguration findings: {len(misconfigurations)}",
        f"- Secret findings: {len(secrets)}",
        f"- Automated changes applied: {len(changes)}",
        "",
        "## Changes applied",
        "",
    ]

    if changes:
        lines.extend(f"- {safe_text(change)}" for change in changes)
    else:
        lines.append("- No automatic changes were applicable.")

    lines.extend(["", "## Findings", "", "### Vulnerabilities", ""])

    if vulnerabilities:
        for item in vulnerabilities:
            lines.append(
                f"- **{item['id']}** — {item['package']} "
                f"({item['installed']} → {item['fixed'] or 'no fixed version'}); "
                f"severity: {item['severity']}; file: {item['target']}"
            )
    else:
        lines.append("- None found.")

    lines.extend(["", "### Misconfigurations", ""])

    if misconfigurations:
        for item in misconfigurations:
            lines.append(
                f"- **{item['id']}** — {item['title']}; "
                f"severity: {item['severity']}; file: {item['target']}"
            )
    else:
        lines.append("- None found.")

    lines.extend(["", "### Secret findings", ""])

    if secrets:
        for item in secrets:
            line = item["line"] if item["line"] is not None else "unknown"
            lines.append(
                f"- **{item['id']}** — severity: {item['severity']}; "
                f"file: {item['target']}; line: {line}. "
                "Secret value intentionally omitted."
            )
    else:
        lines.append("- None found.")

    lines.extend([
        "",
        "## Important",
        "",
        "Automated changes must be reviewed before merging. "
        "Dependency updates may require application testing. "
        "Exposed credentials must be rotated; replacing a value in a file "
        "does not invalidate a leaked credential.",
        "",
    ])

    Path(output).write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(
        description="Apply safe, configured Trivy remediation rules."
    )
    parser.add_argument("--report", required=True)
    parser.add_argument("--rules", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    report = load_report(args.report)

    rules_path = Path(args.rules)
    if rules_path.exists():
        rules = json.loads(rules_path.read_text(encoding="utf-8"))
    else:
        rules = {"replacements": []}

    vulnerabilities, misconfigurations, secrets = get_findings(report)

    changes = []
    changes.extend(update_requirements(vulnerabilities))
    changes.extend(update_npm_dependencies(vulnerabilities))

    changes.extend(
        apply_file_replacement_rules(
            {
                "misconfigurations": misconfigurations,
                "secrets": secrets,
            },
            rules,
        )
    )

    write_report(
        args.output,
        vulnerabilities,
        misconfigurations,
        secrets,
        changes,
    )

    print(f"Findings processed: {len(vulnerabilities) + len(misconfigurations) + len(secrets)}")
    print(f"Automatic changes applied: {len(changes)}")


if __name__ == "__main__":
    main()
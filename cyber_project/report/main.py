# main.py
# CLI interface — run this from terminal to scan a repo

import argparse
from scanner import scan_repo
from report import generate_html_report

def print_cli_results(findings):
    """Print findings in a clean table format to terminal"""
    if not findings:
        print("✅ No secrets found!")
        return

    print(f"{'TYPE':<25} {'SEVERITY':<10} {'FILE':<40} {'LINE':<6}")
    print("-" * 85)

    for f in findings:
        sev_color = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[94m"}
        reset = "\033[0m"
        color = sev_color.get(f["severity"], "")
        print(f"{f['type']:<25} {color}{f['severity']:<10}{reset} {f['file']:<40} {f['line']:<6}")
        print(f"  └─ Match: {f['match']}\n")


def main():
    parser = argparse.ArgumentParser(
        description="🔍 GitHub Secret Scanner - Find leaked secrets in public repos"
    )
    parser.add_argument("url",           help="GitHub repo URL (e.g. https://github.com/user/repo)")
    parser.add_argument("--token", "-t", help="GitHub Personal Access Token", default=None)
    parser.add_argument("--report", "-r",help="Generate HTML report", action="store_true")

    args = parser.parse_args()

    # Run the scan
    findings = scan_repo(args.url, token=args.token)

    # Show CLI output
    print_cli_results(findings)

    # Generate HTML report if requested
    if args.report:
        generate_html_report(findings, args.url)


if __name__ == "__main__":
    main()
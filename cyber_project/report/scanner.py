# scanner.py
# This is the brain of the tool — fetches repo files and scans them

import re               # regex library — for pattern matching
import requests         # for making HTTP requests to GitHub API
import base64           # GitHub sends file content encoded in base64
from patterns import SECRET_PATTERNS  # import our patterns

# ─── STEP 1: Parse GitHub URL ───────────────────────────────────────────────
def parse_github_url(url):
    """
    Extracts owner and repo name from a GitHub URL.
    Example: https://github.com/torvalds/linux → ('torvalds', 'linux')
    """
    url = url.rstrip('/')
    parts = url.replace("https://github.com/", "").split("/")
    if len(parts) < 2:
        return None, None
    return parts[0], parts[1]


# ─── STEP 2: Get all files in the repo ──────────────────────────────────────
def get_all_files(owner, repo, token=None):
    """
    Uses GitHub API to get a flat list of ALL files in the repo.
    The 'tree' endpoint gives us every file path at once.
    """
    headers = {}
    if token:
        headers["Authorization"] = f"token {token}"  # adds your token to avoid rate limits

    url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/HEAD?recursive=1"
    response = requests.get(url, headers=headers)

    if response.status_code != 200:
        print(f"[ERROR] Could not fetch repo. Status: {response.status_code}")
        return []

    data = response.json()
    # Filter only files (not folders), skip binary files
    files = [
        item["path"] for item in data.get("tree", [])
        if item["type"] == "blob" and not item["path"].endswith(
            ('.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
             '.pdf', '.zip', '.exe', '.bin', '.woff', '.ttf')
        )
    ]
    return files


# ─── STEP 3: Read a single file's content ───────────────────────────────────
def get_file_content(owner, repo, filepath, token=None):
    """
    Fetches the content of a single file from GitHub.
    GitHub returns content as base64 encoded text, so we decode it.
    """
    headers = {}
    if token:
        headers["Authorization"] = f"token {token}"

    url = f"https://api.github.com/repos/{owner}/{repo}/contents/{filepath}"
    response = requests.get(url, headers=headers)

    if response.status_code != 200:
        return None

    data = response.json()
    try:
        # Decode base64 → real text
        content = base64.b64decode(data["content"]).decode("utf-8", errors="ignore")
        return content
    except Exception:
        return None


# ─── STEP 4: Scan a file's content for secrets ──────────────────────────────
def scan_content(content, filepath):
    """
    Runs every regex pattern against the file content.
    Returns a list of findings (matches).
    """
    findings = []

    for secret_type, pattern in SECRET_PATTERNS.items():
        matches = re.findall(pattern, content)
        if matches:
            # For each match, record where it was found
            for match in matches:
                match_str = match if isinstance(match, str) else match[0]
                # Find the line number
                for i, line in enumerate(content.splitlines(), 1):
                    if match_str[:10] in line:  # check first 10 chars to find the line
                        findings.append({
                            "file": filepath,
                            "type": secret_type,
                            "line": i,
                            "match": match_str[:60] + "..." if len(match_str) > 60 else match_str,
                            "severity": get_severity(secret_type)
                        })
                        break

    return findings


# ─── HELPER: Assign severity level ──────────────────────────────────────────
def get_severity(secret_type):
    high = ["AWS Access Key", "AWS Secret Key", "Private Key", "Stripe Secret Key",
            "Database URL", "GitHub Token"]
    medium = ["Google API Key", "Slack Token", "JWT Token", "SendGrid API Key",
              "Twilio API Key", "Heroku API Key"]

    if secret_type in high:
        return "HIGH"
    elif secret_type in medium:
        return "MEDIUM"
    else:
        return "LOW"


# ─── STEP 5: Main scan function ─────────────────────────────────────────────
def scan_repo(repo_url, token=None):
    """
    Full pipeline: URL → files → scan each file → return all findings
    """
    print(f"\n🔍 Starting scan on: {repo_url}\n")

    owner, repo = parse_github_url(repo_url)
    if not owner:
        print("[ERROR] Invalid GitHub URL.")
        return []

    print(f"📁 Fetching file list for {owner}/{repo}...")
    files = get_all_files(owner, repo, token)
    print(f"✅ Found {len(files)} files to scan\n")

    all_findings = []

    for i, filepath in enumerate(files, 1):
        print(f"  Scanning ({i}/{len(files)}): {filepath}", end="\r")
        content = get_file_content(owner, repo, filepath, token)
        if content:
            findings = scan_content(content, filepath)
            all_findings.extend(findings)

    print(f"\n\n✅ Scan complete! Found {len(all_findings)} potential secret(s).\n")
    return all_findings
# app.py
# Flask Web Dashboard — run this to get a browser interface

from flask import Flask, render_template, request, jsonify
from scanner import scan_repo
from report import generate_html_report
import threading

app = Flask(__name__)

# Store scan results in memory (simple approach for beginners)
scan_results = {}

@app.route("/")
def index():
    return render_template("dashboard.html")

@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json()
    repo_url = data.get("url", "").strip()
    token    = data.get("token", "").strip() or None

    if not repo_url:
        return jsonify({"error": "Please enter a GitHub URL"}), 400

    try:
        findings = scan_repo(repo_url, token=token)
        generate_html_report(findings, repo_url)

        # Organize by severity for dashboard
        return jsonify({
            "total":    len(findings),
            "high":     len([f for f in findings if f["severity"] == "HIGH"]),
            "medium":   len([f for f in findings if f["severity"] == "MEDIUM"]),
            "low":      len([f for f in findings if f["severity"] == "LOW"]),
            "findings": findings
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    print("\n🚀 Secret Scanner Dashboard running at: http://localhost:5000\n")
    app.run(debug=True, port=5000)
# AI DevSecOps Scanner: full build guide (laptop + GitHub)

**The story you will build:** the clean app passes the security gate. Then you add risky code in a branch, the pipeline blocks it, and the AI explains the fix. You fix it, and it deploys. That story is what you show employers.

**Analogy for the whole project:** the airport. Your code is the passenger. The scanners are the metal detectors. The AI is the officer who explains what beeped. The security gate is the door that stays shut if something dangerous is found.

I wrote the commands for **Linux, Mac, or Windows with WSL** (the same Linux-style terminal everywhere).

---

## Part A: Set up your laptop (one time)

**Step 1. Windows only: install WSL.**
Open PowerShell as Administrator:
```
wsl --install
```
Restart, then open **Ubuntu** from the Start menu. Use this terminal for everything below. Install **Docker Desktop**, then go to Settings → Resources → WSL integration and turn it on for Ubuntu.

**Step 2. Install the basic tools (Ubuntu/WSL).**
```
sudo apt update && sudo apt install -y git python3 python3-venv python3-pip curl
```
*(Mac: `brew install git python`. Docker Desktop is needed on Mac too.)*

**Step 3. Install Gitleaks (the secret finder).**
```
curl -sSL https://github.com/gitleaks/gitleaks/releases/download/v8.18.4/gitleaks_8.18.4_linux_x64.tar.gz | tar -xz gitleaks
sudo mv gitleaks /usr/local/bin/
gitleaks version
```
*How it works:* it downloads a zip, unpacks the program, and moves it into a folder your terminal searches for commands. (Mac: `brew install gitleaks`.)

**Step 4. Install Trivy (the Docker image scanner).**
```
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sudo sh -s -- -b /usr/local/bin v0.58.1
trivy --version
```
*(Mac: `brew install trivy`. If that version is not found, use the latest one from Trivy's GitHub releases page.)*

**Step 5. Check Docker works.**
```
docker run --rm hello-world
```

---

## Part B: Create the project and the clean app

**Step 6. Folders and Python environment.**
```
mkdir ai-devsecops-scanner && cd ai-devsecops-scanner
mkdir -p app tests scripts .github/workflows
touch app/__init__.py
python3 -m venv .venv
source .venv/bin/activate
```
*How it works:* `.venv` is a private box for this project's Python packages, so nothing mixes with other projects. You must run `source .venv/bin/activate` each time you open a new terminal. (Git Bash on Windows uses `source .venv/Scripts/activate`.)

**Step 7. Requirements.**
```
cat > app/requirements.txt <<'EOF'
Flask>=3.1.0
gunicorn>=23.0.0
EOF
pip install -r app/requirements.txt bandit pip-audit requests pytest
```

**Step 8. The clean app.**
```
cat > app/main.py <<'EOF'
import os

from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/")
def home():
    return jsonify(message="AI DevSecOps Scanner demo is running", status="ok")


@app.route("/health")
def health():
    return jsonify(status="healthy")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
EOF
```

**Step 9. A test.**
```
cat > tests/test_app.py <<'EOF'
from app.main import app


def test_health():
    client = app.test_client()
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json()["status"] == "healthy"
EOF
python -m pytest -q
```
You should see `1 passed`.

**Step 10. Dockerfile.**
```
cat > Dockerfile <<'EOF'
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
RUN pip install --no-cache-dir --upgrade pip setuptools
COPY app/requirements.txt app/requirements.txt
RUN pip install --no-cache-dir -r app/requirements.txt
COPY app/ app/
RUN useradd --create-home appuser
USER appuser
EXPOSE 8000
CMD gunicorn --bind 0.0.0.0:${PORT:-8000} app.main:app
EOF
```
*Why these lines:* upgrading setuptools removes a known HIGH vulnerability in the base image. Running as `appuser` instead of root is a security best practice.

**Step 11. Helper files.**
```
cat > .gitignore <<'EOF'
.venv/
__pycache__/
reports/
.env
.pytest_cache/
EOF

cat > .dockerignore <<'EOF'
.venv
.git
reports
tests
EOF

cat > .gitleaks.toml <<'EOF'
[extend]
useDefault = true

[allowlist]
paths = [
  '''\.venv/''',
  '''reports/''',
]
EOF
```
*How it works:* the Gitleaks file says "use all the normal rules, but don't scan my `.venv` or `reports` folders."

**Step 12. Test the container on your laptop.**
```
docker build -t ai-devsecops-scanner:local .
docker run --rm -p 8000:8000 ai-devsecops-scanner:local
```
Open `http://localhost:8000/health` in your browser. Stop it with Ctrl+C.

**Step 13. First commit.**
```
git init
git branch -M main
git add .
git commit -m "Add clean Flask app, tests and Dockerfile"
```

---

## Part C: The AI explainer script

**Step 14. Create `scripts/ai_explain.py`.**
```
cat > scripts/ai_explain.py <<'EOF'
"""Read scanner reports, ask Gemini to explain them, write reports/ai_report.md."""
import json
import os
from pathlib import Path

import requests

REPORTS = Path("reports")
MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
API_KEY = os.environ.get("GEMINI_API_KEY")


def load(name):
    path = REPORTS / name
    if not path.exists() or path.stat().st_size == 0:
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def collect():
    findings = []

    for item in load("gitleaks.json") or []:
        findings.append({
            "tool": "Gitleaks",
            "severity": "HIGH",
            "title": item.get("Description", "Secret found"),
            "where": f'{item.get("File")}:{item.get("StartLine")}',
            "detail": "A secret value was found in the code.",
        })

    bandit = load("bandit.json") or {}
    for item in bandit.get("results", []):
        findings.append({
            "tool": "Bandit",
            "severity": item["issue_severity"],
            "title": f'{item["test_id"]} {item["test_name"]}',
            "where": f'{item["filename"]}:{item["line_number"]}',
            "detail": item["issue_text"],
        })

    audit = load("pip-audit.json") or {}
    for dep in audit.get("dependencies", []):
        for vuln in dep.get("vulns", []):
            fixes = ", ".join(vuln.get("fix_versions", [])) or "none yet"
            findings.append({
                "tool": "pip-audit",
                "severity": "HIGH",
                "title": f'{dep["name"]} {dep["version"]} - {vuln["id"]}',
                "where": "app/requirements.txt",
                "detail": f"Fixed in versions: {fixes}",
            })

    trivy = load("trivy.json") or {}
    for result in trivy.get("Results", []):
        for vuln in result.get("Vulnerabilities") or []:
            findings.append({
                "tool": "Trivy",
                "severity": vuln.get("Severity", "UNKNOWN"),
                "title": f'{vuln["VulnerabilityID"]} in {vuln["PkgName"]} {vuln["InstalledVersion"]}',
                "where": result.get("Target", ""),
                "detail": f'Fixed in: {vuln.get("FixedVersion", "n/a")}',
            })

    return findings


def should_fail(findings):
    return any(f["severity"].upper() in ("HIGH", "CRITICAL") for f in findings)


def ask_gemini(findings):
    prompt = (
        "You are a friendly security teacher. Below are findings from an automated scan.\n"
        "Explain in very simple words, grouped by problem: "
        "1) what the problem is, 2) why it is dangerous, "
        "3) exactly how to fix it, with a short code or command example.\n"
        "End with a risk score from 1 to 10 and a one-line verdict.\n"
        "Use short markdown. Do not invent findings.\n\n"
        + json.dumps(findings[:25], indent=2)
    )
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL}:generateContent"
    response = requests.post(
        url,
        headers={"x-goog-api-key": API_KEY, "Content-Type": "application/json"},
        json={"contents": [{"parts": [{"text": prompt}]}]},
        timeout=60,
    )
    response.raise_for_status()
    return response.json()["candidates"][0]["content"]["parts"][0]["text"]


def main():
    REPORTS.mkdir(exist_ok=True)
    findings = collect()
    failed = should_fail(findings)

    counts = {}
    for f in findings:
        counts[f["tool"]] = counts.get(f["tool"], 0) + 1

    lines = [
        "# AI DevSecOps Report",
        "",
        f"**Security gate:** {'FAIL - deploy blocked' if failed else 'PASS'}",
        "",
        "| Tool | Findings |",
        "|---|---|",
    ]
    for tool in ["Gitleaks", "Bandit", "pip-audit", "Trivy"]:
        lines.append(f"| {tool} | {counts.get(tool, 0)} |")

    if findings:
        if not API_KEY:
            explanation = "GEMINI_API_KEY is not set, so the AI explanation was skipped."
        else:
            try:
                explanation = ask_gemini(findings)
            except Exception as err:
                explanation = f"AI explanation failed ({err}). Raw findings are listed below."
        lines += ["", "## AI explanation", "", explanation, "", "## Raw findings", ""]
        lines += [f"- [{f['severity']}] {f['tool']}: {f['title']} ({f['where']})" for f in findings]
    else:
        lines += ["", "No problems found. Safe to deploy."]

    (REPORTS / "ai_report.md").write_text("\n".join(lines), encoding="utf-8")
    (REPORTS / "gate.txt").write_text("FAIL" if failed else "PASS", encoding="utf-8")
    print(f"Gate: {'FAIL' if failed else 'PASS'} | findings: {len(findings)}")


if __name__ == "__main__":
    main()
EOF
```
*How it works, in 4 moves:* (1) read each scanner's JSON file, (2) turn all of them into one simple list, (3) send the list to Gemini for a simple-words explanation, (4) write `ai_report.md` and a `gate.txt` containing PASS or FAIL.

**Important design point:** the PASS/FAIL decision is made by plain code, **not by the AI**. AI can be wrong, so it explains but never decides.

If the AI step ever shows a 404 error, your model name is old. Check the current name in Google AI Studio and run `export GEMINI_MODEL="new-name"`.

---

## Part D: Scan on your laptop

**Step 15. The local scan script.**
```
cat > scripts/scan_local.sh <<'EOF'
#!/usr/bin/env bash
set -u
mkdir -p reports

echo "1/5 Gitleaks (secrets)"
gitleaks detect --no-git --source . --config .gitleaks.toml --redact \
  --report-format json --report-path reports/gitleaks.json --exit-code 0 --no-banner

echo "2/5 Bandit (code problems)"
bandit -r app -f json -o reports/bandit.json -q || true

echo "3/5 pip-audit (library problems)"
pip-audit -r app/requirements.txt -f json -o reports/pip-audit.json || true

echo "4/5 Docker build + Trivy (image problems)"
docker build -t ai-devsecops-scanner:local .
trivy image --format json --output reports/trivy.json \
  --severity HIGH,CRITICAL --ignore-unfixed ai-devsecops-scanner:local

echo "5/5 AI explanation"
python scripts/ai_explain.py
echo
cat reports/ai_report.md
EOF
```

**Step 16. Save your Gemini key for this terminal only.**
```
export GEMINI_API_KEY="paste-your-key-here"
```
Never write the key inside a file in the project.

**Step 17. Run it on the clean app.**
```
bash scripts/scan_local.sh
```
Expected: `Gate: PASS`. The first run is slow because Trivy downloads its database.

If Trivy flags something HIGH in the base image, rebuild with `docker build --pull --no-cache -t ai-devsecops-scanner:local .` and run again.

**Step 18. Commit.**
```
git add .
git commit -m "Add AI explainer and local scan script"
```

---

## Part E: GitHub, secrets, Render

**Step 19. Create the GitHub repo.** On github.com, create a new **empty** repo named `ai-devsecops-scanner` (no README). Connect it:
```
git remote add origin https://github.com/Sohail-DevOps/ai-devsecops-scanner.git
```
Don't push yet.

**Step 20. Add secrets.** In the repo go to Settings → Secrets and variables → Actions → New repository secret. Add these 4:

| Name | Value |
|---|---|
| `GEMINI_API_KEY` | your Gemini key |
| `DOCKERHUB_USERNAME` | your Docker Hub username |
| `DOCKERHUB_TOKEN` | Docker Hub → Account settings → Security → New access token |
| `RENDER_DEPLOY_HOOK` | from Step 21 |

**Step 21. Render setup.** On Render, choose New → Web Service → connect this repo → Runtime **Docker** → **Free** plan → Auto-Deploy **Off**. After it is created, open Settings, copy the **Deploy Hook** URL, and save it as the `RENDER_DEPLOY_HOOK` secret.

*How it works:* Render only deploys when your pipeline calls that URL, which happens only after the security gate passes.

---

## Part F: The pipeline

**Step 22. Create the workflow file.**
```
cat > .github/workflows/devsecops.yml <<'EOF'
name: AI DevSecOps Pipeline

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read
  pull-requests: write

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Install Python tools
        run: pip install -r app/requirements.txt bandit pip-audit requests pytest

      - name: Run tests
        run: python -m pytest -q

      - name: Install Gitleaks and Trivy
        run: |
          curl -sSL https://github.com/gitleaks/gitleaks/releases/download/v8.18.4/gitleaks_8.18.4_linux_x64.tar.gz | tar -xz gitleaks
          sudo mv gitleaks /usr/local/bin/
          curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sudo sh -s -- -b /usr/local/bin v0.58.1

      - name: Scan for secrets (Gitleaks)
        run: |
          mkdir -p reports
          gitleaks detect --no-git --source . --config .gitleaks.toml --redact \
            --report-format json --report-path reports/gitleaks.json --exit-code 0 --no-banner

      - name: Scan code (Bandit)
        run: bandit -r app -f json -o reports/bandit.json -q || true

      - name: Scan libraries (pip-audit)
        run: pip-audit -r app/requirements.txt -f json -o reports/pip-audit.json || true

      - name: Build image and scan it (Trivy)
        run: |
          docker build -t ai-devsecops-scanner:scan .
          trivy image --format json --output reports/trivy.json \
            --severity HIGH,CRITICAL --ignore-unfixed ai-devsecops-scanner:scan

      - name: AI explanation
        env:
          GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
        run: python scripts/ai_explain.py

      - name: Show report on the run page
        if: always()
        run: cat reports/ai_report.md >> "$GITHUB_STEP_SUMMARY"

      - name: Save reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: security-reports
          path: reports/

      - name: Comment on pull request
        if: always() && github.event_name == 'pull_request'
        uses: actions/github-script@v7
        with:
          script: |
            const fs = require('fs');
            const body = fs.readFileSync('reports/ai_report.md', 'utf8');
            await github.rest.issues.createComment({
              owner: context.repo.owner,
              repo: context.repo.repo,
              issue_number: context.issue.number,
              body: body,
            });

      - name: Security gate
        run: |
          if grep -q FAIL reports/gate.txt; then
            echo "Security gate FAILED: HIGH or CRITICAL problems found"
            exit 1
          fi
          echo "Security gate passed"

  deploy:
    needs: security-scan
    if: github.ref == 'refs/heads/main' && github.event_name == 'push'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: docker/login-action@v3
        with:
          username: ${{ secrets.DOCKERHUB_USERNAME }}
          password: ${{ secrets.DOCKERHUB_TOKEN }}

      - uses: docker/build-push-action@v6
        with:
          context: .
          push: true
          tags: |
            ${{ secrets.DOCKERHUB_USERNAME }}/ai-devsecops-scanner:latest
            ${{ secrets.DOCKERHUB_USERNAME }}/ai-devsecops-scanner:${{ github.sha }}

      - name: Trigger Render deploy
        env:
          HOOK: ${{ secrets.RENDER_DEPLOY_HOOK }}
        run: curl -fsS -X POST "$HOOK"
EOF
```
*How it works:* two jobs. `security-scan` does the checking. `deploy` has `needs: security-scan`, so it **only starts if the scan job succeeded**. That is your gate.

**Step 23. Push the clean version.**
```
git add .
git commit -m "Add DevSecOps pipeline"
git push -u origin main
```
Open the repo's **Actions** tab. Everything should turn green and Render should deploy. Open your Render URL and check `/health`.

---

## Part G: The demo that impresses people

**Step 24. Create a risky branch.**
```
git switch -c feature/add-ping
```

**Step 25. Add risky code on purpose.**
```
cat > app/main.py <<'EOF'
import hashlib
import os
import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)

API_SECRET_KEY = "x7Kp9Qz2Lm4Vb8Nc3Rt6Yw1Hd5Jf0Sa"  # fake key, for the demo only


@app.route("/")
def home():
    return jsonify(message="AI DevSecOps Scanner demo is running", status="ok")


@app.route("/health")
def health():
    return jsonify(status="healthy")


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/hash")
def hash_value():
    value = request.args.get("value", "")
    return hashlib.md5(value.encode()).hexdigest()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)
EOF

cat > app/requirements.txt <<'EOF'
Flask==2.2.0
Werkzeug==2.2.2
gunicorn>=23.0.0
EOF
```
*What is wrong on purpose:* a hardcoded secret, `shell=True` with user input (an attacker can run commands on your server), a weak MD5 hash, debug mode on, and old Flask/Werkzeug versions with known security holes.

**Step 26. See it fail on your laptop first.**
```
pip install -r app/requirements.txt
bash scripts/scan_local.sh
```
Expected: `Gate: FAIL`, with the AI report explaining each problem in simple words.

**Step 27. Push the branch and open a pull request.**
```
git add .
git commit -m "Add ping and hash endpoints"
git push -u origin feature/add-ping
```
On GitHub, click **Compare & pull request** and open the PR. The pipeline goes **red**, and the AI report appears as a comment on the PR. Take a screenshot for your portfolio.

**Step 28. Fix the problems.** Restore the clean requirements and write safe code:
```
cat > app/requirements.txt <<'EOF'
Flask>=3.1.0
gunicorn>=23.0.0
EOF

cat > app/main.py <<'EOF'
import hashlib
import os
import re
import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)

API_SECRET_KEY = os.environ.get("API_SECRET_KEY", "")  # read from environment, never hardcode

HOST_PATTERN = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


@app.route("/")
def home():
    return jsonify(message="AI DevSecOps Scanner demo is running", status="ok")


@app.route("/health")
def health():
    return jsonify(status="healthy")


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    if not HOST_PATTERN.match(host):
        return jsonify(error="invalid host"), 400
    result = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True, timeout=5)
    return jsonify(output=result.stdout)


@app.route("/hash")
def hash_value():
    value = request.args.get("value", "")
    return hashlib.sha256(value.encode()).hexdigest()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
EOF

pip install -r app/requirements.txt
bash scripts/scan_local.sh
```
Expected: `Gate: PASS`. (If Bandit still shows a LOW item about `subprocess`, that is fine. Only HIGH and CRITICAL block.) The `ping` command also needs to exist in the container. If you use `/ping` in production, add `iputils-ping` to the Dockerfile, or remove that route.

**Step 29. Push the fix.**
```
git add .
git commit -m "Fix security problems found by scanner"
git push
```
The PR turns **green**. Click **Merge**. The `deploy` job then runs and Render updates your app.

---

## Part H: Finish like a professional

**Step 30. Make the gate truly strict (2 minutes).** Settings → Branches → Add rule for `main` → tick "Require status checks to pass" → choose `security-scan`. Now nobody can merge failing code, even by mistake.

**Step 31. Write the README.** Include a flow diagram, the screenshots of the red PR comment and the green run, the tools table, and the "how to run on your laptop" commands from this guide.

**Step 32. Post on LinkedIn.** Something like:
> "I built a pipeline that blocks insecure code automatically and explains the fix with AI. Tools: GitHub Actions, Gitleaks, Bandit, Trivy, pip-audit, Gemini, Docker, Render."

Add the repo link and the red-then-green screenshots.

---

## If something goes wrong

| Problem | Fix |
|---|---|
| Gitleaks finds nothing in the risky branch | Change the fake key to another random-looking 30+ character string |
| `pip-audit` finds nothing | Make sure the branch really has the pinned old Flask/Werkzeug lines |
| Trivy download error (TOOMANYREQUESTS) | Wait a few minutes and re-run |
| AI step says 404 or model error | Set `GEMINI_MODEL` to the current model name from AI Studio |
| Clean main fails on Trivy | A new HIGH issue appeared in the base image. Rebuild with `--pull --no-cache` |

Tell me which step you get stuck on and paste the exact error, and I'll help you fix it. When you finish, I can write your README and the LinkedIn post. I can also turn this guide into a Claude Doc you can keep, if you'd like.

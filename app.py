from flask import Flask, render_template, request
from urllib.parse import urlparse
import re
import ipaddress

app = Flask(__name__)

URL_RE = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.IGNORECASE)
URGENCY_TERMS = [
    "urgent", "immediately", "within 24 hours", "suspended", "verify now",
    "act now", "limited time", "final warning", "unusual activity"
]
CREDENTIAL_TERMS = [
    "password", "login", "sign in", "verify your account", "credentials",
    "one-time password", "otp", "bank details", "card number"
]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at"}
RISKY_TLDS = {".zip", ".mov", ".click", ".top", ".work", ".country", ".gq", ".tk"}

def normalize_url(value):
    value = value.strip().rstrip(".,);]}")
    if value.lower().startswith("www."):
        return "http://" + value
    return value

def analyze_url(value):
    findings = []
    score = 0
    normalized = normalize_url(value)
    try:
        parsed = urlparse(normalized)
        host = (parsed.hostname or "").lower()
        if not host:
            return {"url": value, "score": 0, "findings": ["Could not parse a hostname; inspect manually."], "valid": False}

        if parsed.scheme != "https":
            score += 10
            findings.append(("Medium", "URL does not use HTTPS. This alone does not prove a URL is malicious."))
        if "@" in parsed.netloc:
            score += 20
            findings.append(("High", "An @ symbol appears in the authority section and may obscure the destination host."))
        try:
            ipaddress.ip_address(host)
            score += 25
            findings.append(("High", "The hostname is an IP address rather than a conventional domain."))
        except ValueError:
            pass
        if host.startswith("xn--") or ".xn--" in host:
            score += 20
            findings.append(("High", "Punycode appears in the hostname; check for possible lookalike-domain abuse."))
        if host in SHORTENERS:
            score += 15
            findings.append(("Medium", "This is a URL-shortening domain, so the final destination is not visible here."))
        if any(host.endswith(tld) for tld in RISKY_TLDS):
            score += 10
            findings.append(("Medium", "The domain uses a TLD sometimes seen in abuse; TLD alone is not proof of maliciousness."))
        if len(normalized) > 100:
            score += 10
            findings.append(("Low", "The URL is unusually long."))
        if host.count("-") >= 3:
            score += 10
            findings.append(("Low", "The hostname contains several hyphens; inspect for brand impersonation."))
        if re.search(r"(login|verify|secure|account|update|wallet|password)", parsed.path, re.I):
            score += 10
            findings.append(("Low", "The path contains account/security-related terms; verify the context and domain."))
        if not findings:
            findings.append(("Info", "No configured URL indicators were triggered. This does not establish that the URL is safe."))
        return {"url": value, "score": min(score, 100), "findings": findings, "valid": True}
    except Exception:
        return {"url": value, "score": 0, "findings": ["Could not parse this URL. Inspect it manually."], "valid": False}

def analyze_email(email_text, sender):
    lower = email_text.lower()
    findings = []
    score = 0

    urgency_hits = sorted({term for term in URGENCY_TERMS if term in lower})
    if urgency_hits:
        score += min(15 + 5 * (len(urgency_hits) - 1), 25)
        findings.append(("Medium", "Urgency or pressure language found: " + ", ".join(urgency_hits) + "."))

    credential_hits = sorted({term for term in CREDENTIAL_TERMS if term in lower})
    if credential_hits:
        score += min(15 + 3 * (len(credential_hits) - 1), 24)
        findings.append(("Medium", "Account, credential or sensitive-information language found: " + ", ".join(credential_hits) + "."))

    if re.search(r"\b(dear customer|dear user|valued customer)\b", lower):
        score += 10
        findings.append(("Low", "Generic greeting detected; compare with the sender's usual communication."))

    urls = [normalize_url(u) for u in URL_RE.findall(email_text)]
    url_results = [analyze_url(u) for u in urls]
    if url_results:
        max_url = max((r["score"] for r in url_results), default=0)
        score += min(35, round(max_url * 0.35))
        findings.append(("Info", f"Found {len(url_results)} URL(s); URL indicators contribute to the overall assessment."))

    if sender.strip() and "@" in sender:
        domain = sender.rsplit("@", 1)[1].strip().lower()
        if domain and (domain in {"gmail.com", "outlook.com", "yahoo.com"}):
            findings.append(("Info", "Sender uses a common consumer email provider; this is not suspicious by itself. Verify the sender independently."))
        if domain and any(word in domain for word in ["secure", "support", "verify", "account"]):
            score += 8
            findings.append(("Low", "Sender domain contains security/account-related wording; check for impersonation."))

    if not findings:
        findings.append(("Info", "No configured email indicators were triggered. This does not establish that the email is safe."))

    score = min(score, 100)
    level = "High" if score >= 60 else "Medium" if score >= 30 else "Low"
    return {"score": score, "level": level, "findings": findings, "urls": url_results}

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    mode = "email"
    email_text = ""
    sender = ""
    url_text = ""
    if request.method == "POST":
        mode = request.form.get("mode", "email")
        if mode == "url":
            url_text = request.form.get("url_text", "").strip()
            if url_text:
                item = analyze_url(url_text)
                score = item["score"]
                result = {
                    "title": "URL assessment",
                    "score": score,
                    "level": "High" if score >= 50 else "Medium" if score >= 25 else "Low",
                    "findings": item["findings"],
                    "urls": []
                }
        else:
            email_text = request.form.get("email_text", "").strip()
            sender = request.form.get("sender", "").strip()
            if email_text:
                result = analyze_email(email_text, sender)
                result["title"] = "Email assessment"
    return render_template("index.html", result=result, mode=mode, email_text=email_text, sender=sender, url_text=url_text)

if __name__ == "__main__":
    app.run(debug=True)

import re
from urllib.parse import urlparse
from .ml_engine import PhishingMLEngine

ML = PhishingMLEngine()

SUSPICIOUS_WORDS = {
    "verify", "urgent", "immediately", "suspended", "locked", "password",
    "credential", "login", "sign in", "confirm", "invoice", "payment",
    "refund", "gift card", "wire transfer", "bank", "security alert",
    "unusual activity", "winner", "prize", "click here", "act now",
    "limited time", "otp", "one time password", "reset", "account"
}
PRESSURE_PHRASES = {
    "within 24 hours", "final warning", "immediate action", "act now",
    "without delay", "your account will", "failure to", "last chance",
    "do not ignore", "avoid suspension", "avoid closure"
}
IMPERSONATION_TERMS = {
    "microsoft", "google", "apple", "paypal", "amazon", "netflix",
    "bank", "hr department", "administrator", "ceo", "finance team",
    "support team", "security team"
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy"}
DANGEROUS_EXTENSIONS = {".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".hta", ".jar", ".msi"}

def clamp(n, low=0, high=100):
    return max(low, min(high, n))

def severity_from_score(score):
    if score >= 85: return "Critical"
    if score >= 65: return "High"
    if score >= 40: return "Medium"
    if score >= 20: return "Low"
    return "Minimal"

def verdict_from_score(score):
    if score >= 65: return "Likely Phishing"
    if score >= 40: return "Suspicious"
    return "Likely Safe"

def text_signals(text):
    lower = text.lower()
    reasons, score = [], 0
    matches = sorted({w for w in SUSPICIOUS_WORDS if w in lower})
    if matches:
        add = min(28, 4 + len(matches) * 3)
        score += add
        reasons.append({"title":"Suspicious language detected","detail":"Common phishing/social-engineering terms found: " + ", ".join(matches[:8]),"weight":add})
    pressure = sorted({p for p in PRESSURE_PHRASES if p in lower})
    if pressure:
        add = min(18, 8 + len(pressure) * 4)
        score += add
        reasons.append({"title":"Urgency / pressure tactics","detail":"The message attempts to rush the recipient into action.","weight":add})
    brands = sorted({p for p in IMPERSONATION_TERMS if p in lower})
    if brands and any(k in lower for k in ["verify", "login", "password", "payment", "account", "security"]):
        score += 12
        reasons.append({"title":"Possible authority impersonation","detail":"Brand or authority language appears together with a sensitive request.","weight":12})
    if re.search(r"\b(password|otp|one time password|pin|cvv|credit card|credentials?)\b", lower):
        score += 18
        reasons.append({"title":"Sensitive information requested","detail":"The content references credentials or authentication/payment data.","weight":18})
    if text.count("!") >= 3:
        score += 6
        reasons.append({"title":"Aggressive punctuation","detail":"Repeated exclamation marks can indicate manipulative urgency.","weight":6})
    if re.search(r"\b[A-Z]{4,}\b", text):
        score += 5
        reasons.append({"title":"High-pressure formatting","detail":"All-caps emphasis was detected.","weight":5})
    return score, reasons

def url_signals(url):
    reasons, score = [], 0
    normalized = url.strip()
    candidate = normalized if "://" in normalized else "http://" + normalized
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()
    except Exception:
        host = ""
    if not host:
        return 30, [{"title":"Malformed URL","detail":"The value does not look like a normal web address.","weight":30}]
    if parsed.scheme != "https":
        score += 8; reasons.append({"title":"No HTTPS","detail":"The URL is not using HTTPS.","weight":8})
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        score += 22; reasons.append({"title":"IP address used as host","detail":"A raw IP address can conceal destination identity.","weight":22})
    if host in SHORTENERS:
        score += 16; reasons.append({"title":"URL shortener detected","detail":"Shortened links hide the final destination.","weight":16})
    if "xn--" in host:
        score += 24; reasons.append({"title":"Punycode domain","detail":"Punycode can be abused for visual look-alike domains.","weight":24})
    if "@" in normalized:
        score += 18; reasons.append({"title":"@ symbol in URL","detail":"The @ symbol can be used to obscure the real destination.","weight":18})
    if host.count(".") >= 3:
        score += 8; reasons.append({"title":"Excessive subdomains","detail":"The hostname contains many subdomain levels.","weight":8})
    if len(normalized) > 110:
        score += 8; reasons.append({"title":"Unusually long URL","detail":"Long addresses can hide suspicious parameters or destinations.","weight":8})
    if host.count("-") >= 2:
        score += 7; reasons.append({"title":"Hyphen-heavy domain","detail":"Multiple hyphens can appear in look-alike or throwaway domains.","weight":7})
    if any(w in normalized.lower() for w in ["login", "verify", "update", "secure", "account", "password", "signin", "banking"]):
        score += 10; reasons.append({"title":"Sensitive-action URL keywords","detail":"The address contains login, verification, or account-security terms.","weight":10})
    return score, reasons

def attachment_signal(filename):
    if not filename: return 0, []
    lower = filename.lower()
    for ext in DANGEROUS_EXTENSIONS:
        if lower.endswith(ext):
            return 28, [{"title":"High-risk attachment type","detail":f"The attachment ends with {ext}, an executable or script format.","weight":28}]
    if lower.endswith((".zip", ".rar", ".7z")):
        return 10, [{"title":"Archive attachment","detail":"Compressed archives can conceal malicious files.","weight":10}]
    return 0, []

def analyze(payload):
    scan_type = (payload.get("scan_type") or "text").lower()
    text = (payload.get("text") or "").strip()
    url = (payload.get("url") or "").strip()
    sender = (payload.get("sender") or "").strip()
    subject = (payload.get("subject") or "").strip()
    attachment = (payload.get("attachment") or "").strip()
    combined = "\n".join(x for x in [sender, subject, text, url] if x)
    ml_prob = ML.phishing_probability(combined)
    reasons, score = [], 0
    t_score, t_reasons = text_signals(combined); score += t_score; reasons.extend(t_reasons)
    if url:
        u_score, u_reasons = url_signals(url); score += u_score; reasons.extend(u_reasons)
    a_score, a_reasons = attachment_signal(attachment); score += a_score; reasons.extend(a_reasons)
    ml_contribution = round(ml_prob * 35)
    score += ml_contribution
    reasons.append({"title":"Machine-learning assessment","detail":f"Local ML classifier estimated {round(ml_prob*100,1)}% phishing probability.","weight":ml_contribution})
    score = int(clamp(score))
    severity, verdict = severity_from_score(score), verdict_from_score(score)
    reasons = sorted(reasons, key=lambda x: x["weight"], reverse=True)
    recommendations = [
        "Do not enter credentials or payment information until the sender and domain are independently verified.",
        "Open the official website manually instead of following suspicious links.",
        "Verify urgent requests using a second trusted communication channel.",
        "Escalate suspicious business messages to the security or IT team."
    ] if score >= 40 else [
        "No strong phishing indicators were detected, but continue normal verification practices.",
        "Confirm unexpected requests independently before sharing sensitive information."
    ]
    target = url or subject or text[:120] or "Untitled scan"
    return {"scan_type":scan_type,"target":target,"risk_score":score,"severity":severity,"verdict":verdict,"ml_probability":round(ml_prob,4),"reasons":reasons[:8],"recommendations":recommendations,"engine":{"mode":"Hybrid ML + Explainable Rules","ml_model":"TF-IDF + Logistic Regression","version":"1.0 GUI Prototype"}}

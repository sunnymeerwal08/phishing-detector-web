from flask import Flask, render_template, request

app = Flask(__name__)

# List of suspicious keywords for phishing
SUSPICIOUS_KEYWORDS = ["login","verify","secure","update","bank","confirm"]

import re
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = ["login","verify","secure","update","bank","confirm","account","ebay","paypal"]

def is_phishing(url):
    url_lower = url.lower()
    parsed = urlparse(url_lower)
    
    # 1. Check for missing scheme
    scheme = parsed.scheme
    if scheme != "https":
        return "⚠️ Suspicious: Not using HTTPS"

    # 2. Check if URL uses IP instead of domain
    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', parsed.netloc):
        return "⚠️ Suspicious: Uses IP address"

    # 3. Check for '@' symbol
    if '@' in url_lower:
        return "⚠️ Suspicious: '@' in URL"

    # 4. Check for too many hyphens or dots
    if url_lower.count('-') > 2 or url_lower.count('.') > 3:
        return "⚠️ Suspicious: Too many hyphens or subdomains"

    # 5. Check for suspicious keywords
    for word in SUSPICIOUS_KEYWORDS:
        if word in url_lower:
            return "⚠️ Potential Phishing URL"

    return "✅ URL looks safe"


@app.route("/", methods=["GET","POST"])
def index():
    result = ""
    url_input = ""
    if request.method == "POST":
        url_input = request.form.get("url")
        result = is_phishing(url_input)
    return render_template("index.html", result=result, url_input=url_input)

if __name__ == "__main__":
    app.run(debug=True)

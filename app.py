import os
import re
from urllib.parse import urlparse
from flask import Flask, render_template_string, request

app = Flask(__name__)

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Phishing URL Detector</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #f4f7f6; margin: 0; padding: 30px; }
        .container { max-width: 700px; margin: 0 auto; background: #ffffff; padding: 30px; border-radius: 10px; box-shadow: 0 4px 15px rgba(0,0,0,0.1); }
        h1 { color: #333; text-align: center; margin-bottom: 25px; }
        .form-group { display: flex; gap: 10px; margin-bottom: 25px; }
        input[type="text"] { flex: 1; padding: 12px 15px; border: 1px solid #ccc; border-radius: 5px; font-size: 16px; }
        button { padding: 12px 25px; background-color: #007bff; color: white; border: none; border-radius: 5px; font-size: 16px; cursor: pointer; }
        button:hover { background-color: #0056b3; }
        .result-box { padding: 20px; border-radius: 8px; margin-top: 20px; text-align: center; font-size: 20px; font-weight: bold; }
        .SAFE { background-color: #d4edda; color: #155724; border: 1px solid #c3e6cb; }
        .SUSPICIOUS { background-color: #fff3cd; color: #856404; border: 1px solid #ffeeba; }
        .PHISHING { background-color: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; }
        .details { margin-top: 25px; border-top: 1px solid #eee; padding-top: 15px; }
        .details h3 { margin-bottom: 15px; color: #555; }
        ul { list-style-type: none; padding: 0; }
        li { padding: 8px 12px; background: #f8f9fa; margin-bottom: 8px; border-radius: 5px; display: flex; justify-content: space-between; }
        .status-safe { color: green; font-weight: bold; }
        .status-warn { color: red; font-weight: bold; }
    </style>
</head>
<body>
    <div class="container">
        <h1>🔍 Phishing URL Detector</h1>
        <form method="POST">
            <div class="form-group">
                <input type="text" name="url" placeholder="Paste URL here (e.g. http://example.com)..." required value="{{ tested_url }}">
                <button type="submit">Analyze</button>
            </div>
        </form>

        {% if verdict %}
        <div class="result-box {{ verdict }}">
            Verdict: {{ verdict }} (Risk Score: {{ score }}/10)
        </div>

        <div class="details">
            <h3>Analysis Breakdown</h3>
            <ul>
                {% for key, val in details.items() %}
                <li>
                    <span>{{ key }}</span>
                    <span class="{% if 'Normal' in val or 'Safe' in val %}status-safe{% else %}status-warn{% endif %}">{{ val }}</span>
                </li>
                {% endfor %}
            </ul>
        </div>
        {% endif %}
    </div>
</body>
</html>
"""

def analyze_url(url):
    features = {}
    score = 0

    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    parsed = urlparse(url)
    domain = parsed.netloc

    ip_pattern = r"(([01]?\d\d?|2[0-4]\d|25[0-5])\.){3}([01]?\d\d?|2[0-4]\d|25[0-5])"
    if re.search(ip_pattern, domain):
        features["Uses IP Address instead of Domain"] = "Suspicious (+3)"
        score += 3
    else:
        features["Uses IP Address instead of Domain"] = "Normal"

    if len(url) > 75:
        features["URL Length"] = "Very Long / Suspicious (+2)"
        score += 2
    elif len(url) > 54:
        features["URL Length"] = "Slightly Long (+1)"
        score += 1
    else:
        features["URL Length"] = "Normal"

    if "@" in url:
        features["Contains '@' Symbol"] = "Suspicious (+2)"
        score += 2
    else:
        features["Contains '@' Symbol"] = "Normal"

    if url.startswith("https://"):
        features["HTTPS Security"] = "Safe (SSL Active)"
    else:
        features["HTTPS Security"] = "No HTTPS / Insecure (+2)"
        score += 2

    shorteners = ["bit.ly", "tinyurl.com", "is.gd", "t.co", "goo.gl", "ow.ly"]
    if any(s in domain for s in shorteners):
        features["URL Shortener Service"] = "Detected (+2)"
        score += 2
    else:
        features["URL Shortener Service"] = "Normal"

    if score >= 4:
        verdict = "PHISHING"
    elif score >= 2:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    return verdict, features, score

@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        target_url = request.form.get('url', '').strip()
        verdict, details, score = analyze_url(target_url)
        return render_template_string(
            HTML_TEMPLATE, 
            verdict=verdict, 
            details=details, 
            score=score, 
            tested_url=target_url
        )
    return render_template_string(HTML_TEMPLATE, tested_url="")

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port)

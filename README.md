# Phishing URL Detector

A Flask-based web application to analyze URLs and identify potential phishing or malicious links using heuristic rules.

## Features
- **IP Address Detection**: Checks if the URL uses a raw IP instead of a domain name.
- **Length Analysis**: Evaluates URL length for suspicious patterns.
- **Symbol & SSL Inspection**: Checks for `@` symbols and valid HTTPS protocol.
- **URL Shortener Check**: Identifies known URL shortening services.

## Setup & Deployment
1. Upload files to GitHub.
2. Deploy to Render as a Web Service:
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `gunicorn app:app`

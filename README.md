# PhishGuard AI – Phishing URL Detection Tool

PhishGuard AI is a machine learning-based phishing detection tool that analyzes URLs and identifies potential phishing threats.

## Features

- Machine learning phishing detection
- Suspicious keyword analysis
- URL structure analysis
- Risk scoring (Low / Medium / High)
- Explanation of suspicious indicators
- Interactive web interface

## Technologies Used

- Python
- Flask
- Scikit-learn
- Random Forest
- HTML / CSS

## How It Works

The tool extracts multiple features from a URL including:

- URL length
- number of dots
- number of hyphens
- suspicious keywords
- presence of IP address
- HTTPS usage
- numeric characters

These features are used by a Random Forest machine learning model to classify URLs as phishing or legitimate.

## Future Improvements

- Domain reputation checks
- SSL certificate validation
- WHOIS domain age detection
- Browser extension integration
- Bulk URL scanning

## Author

Haseeb Rehman
Cybersecurity Student
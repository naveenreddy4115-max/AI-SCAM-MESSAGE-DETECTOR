# 🛡️ SCAMGUARD AI
### AI Scam Message & Fraud Link Detector

SCAMGUARD AI is a Python-based web application that analyzes suspicious messages and URLs to identify potential scam and fraud indicators using Machine Learning and security analysis.

## 🚀 Features

- AI-based message classification
- Scam risk score estimation
- Suspicious keyword detection
- URL detection
- VirusTotal URL analysis
- Analysis history
- Interactive dashboard
- CSV export

## 🛠️ Tech Stack

- Python
- Streamlit
- Scikit-learn
- TF-IDF
- Logistic Regression
- SQLite
- VirusTotal API

## ⚙️ Installation

1. Clone the repository.
2. Install the requirements:

   `pip install -r requirements.txt`

3. Run the application:

   `python -m streamlit run app.py`

## 🔐 VirusTotal API Setup

Configure your VirusTotal API key inside `.streamlit/secrets.toml`.

Example:

```toml
VIRUSTOTAL_API_KEY = "YOUR_API_KEY"
```

Never upload your API key to GitHub.

## ⚠️ Disclaimer

This project is an educational prototype. It cannot guarantee that a message or URL is safe or malicious. Always verify suspicious messages independently.

## 👨‍💻 Project

SCAMGUARD AI — AI Scam Message & Fraud Link Detector.
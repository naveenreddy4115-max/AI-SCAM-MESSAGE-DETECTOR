# 🛡️ ScamShield AI — Scam Message & Fraud Link Detector

A web-based security awareness tool that analyzes suspicious messages and URLs using rule-based indicators to help users identify potential scams and fraudulent links.

## 🚀 Live Demo
https://ai-scam-message-detector-bkbkck2cje2nqzt9reqfsh.streamlit.app/

## ✨ Features

- 📝 **Message Scanner** — Analyze suspicious SMS, messages and text.
- 🔗 **Link Checker** — Identify common suspicious URL characteristics.
- 📊 **Risk Scoring** — Display risk scores and risk levels.
- 🌐 **Telugu & English Guidance** — Simple explanations for users.
- 🗂️ **Scan History** — View previously scanned messages and links.
- 🔍 **History Search** — Search saved scan records.
- 🗑️ **History Management** — Delete individual records or clear history.
- 📥 **Report Export** — Download scan records as CSV.
- 🧪 **VirusTotal Integration** — Optional URL analysis using VirusTotal API.
- 🎨 **Modern UI** — Dark glassmorphism design with readable text and navigation.

## 🛠️ Technologies Used

- Python
- Streamlit
- SQLite
- Requests
- VirusTotal API
- HTML & CSS

## ⚙️ How It Works

1. Enter a suspicious message or URL.
2. Click the scan button.
3. The application analyzes common scam indicators.
4. A risk score and risk level are displayed.
5. Review the detected indicators and safety guidance.
6. View scan history or download a report.

## 💻 Run Locally

### 1. Clone the repository

```bash
git clone https://github.com/naveenreddy4115-max/AI-SCAM-MESSAGE-DETECTOR.git
```

### 2. Open the project folder

```bash
cd AI-SCAM-MESSAGE-DETECTOR
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the application

```bash
streamlit run app.py
```

## 🔐 VirusTotal API Configuration

VirusTotal integration is optional.

Configure your API key in Streamlit secrets. Never publish your API key or `secrets.toml` file publicly.

## ⚠️ Disclaimer

ScamShield AI is an educational scam-awareness and screening tool. It uses rule-based indicators and does not guarantee that a message or URL is safe, malicious, fraudulent or genuine. Risk scores are heuristic scores, not calibrated probabilities. Always verify information through official channels.

## 👨‍💻 Project

Developed as a Python-based security awareness project focused on detecting suspicious messages and fraud links.

**ScamShield AI — Think Before You Click!**

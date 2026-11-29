import streamlit as st
import sqlite3
import requests
import re
import json
from datetime import datetime
from urllib.parse import urlparse

# =========================================================
# CONFIGURATION
# =========================================================

st.set_page_config(
    page_title="SCAMGUARD AI",
    page_icon="🛡️",
    layout="wide"
)

DB_FILE = "scam_history.db"


# =========================================================
# DATABASE
# =========================================================

def get_connection():
    return sqlite3.connect(DB_FILE, timeout=10)


def initialize_database():
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            input_text TEXT,
            result TEXT,
            risk TEXT,
            input_type TEXT
        )
    """)

    conn.commit()

    # Automatically add missing columns if an old database exists
    cur.execute("PRAGMA table_info(history)")
    columns = [column[1] for column in cur.fetchall()]

    required_columns = {
        "timestamp": "TEXT",
        "input_text": "TEXT",
        "result": "TEXT",
        "risk": "TEXT",
        "input_type": "TEXT"
    }

    for column, data_type in required_columns.items():
        if column not in columns:
            cur.execute(
                f"ALTER TABLE history ADD COLUMN {column} {data_type}"
            )

    conn.commit()
    conn.close()


def save_history(input_text, result, risk, input_type):
    try:
        conn = get_connection()
        cur = conn.cursor()

        cur.execute("""
            INSERT INTO history
            (timestamp, input_text, result, risk, input_type)
            VALUES (?, ?, ?, ?, ?)
        """, (
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            input_text,
            result,
            risk,
            input_type
        ))

        conn.commit()
        conn.close()
    except Exception as e:
        st.error(f"History saving error: {e}")


def get_history():
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        SELECT id, timestamp, input_text, result, risk, input_type
        FROM history
        ORDER BY id DESC
    """)

    rows = cur.fetchall()
    conn.close()
    return rows


def delete_history():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM history")
    conn.commit()
    conn.close()


initialize_database()


# =========================================================
# VIRUSTOTAL API
# =========================================================

def get_vt_key():
    try:
        return st.secrets["VIRUSTOTAL_API_KEY"]
    except Exception:
        return ""


def virustotal_check(url):
    key = get_vt_key()

    if not key:
        return {
            "status": "API KEY NOT CONFIGURED",
            "message": "Configure your VirusTotal API key in Streamlit Secrets."
        }

    headers = {"x-apikey": key}

    try:
        # Submit URL
        submit_response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            data={"url": url},
            headers=headers,
            timeout=25
        )

        if submit_response.status_code not in (200, 201):
            return {
                "status": "API ERROR",
                "message": f"VirusTotal returned HTTP {submit_response.status_code}"
            }

        analysis_id = submit_response.json().get("data", {}).get("id")

        if not analysis_id:
            return {
                "status": "SCAN SUBMITTED",
                "message": "The scan was submitted but an analysis ID was not received."
            }

        # Get analysis report
        analysis_response = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers=headers,
            timeout=25
        )

        if analysis_response.status_code != 200:
            return {
                "status": "SCAN SUBMITTED",
                "message": "URL submitted. Report is not available yet."
            }

        analysis_data = analysis_response.json()
        stats = analysis_data.get("data", {}).get("attributes", {}).get(
            "stats", {}
        )

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)

        return {
            "status": "SUCCESS",
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "analysis_id": analysis_id
        }

    except requests.exceptions.Timeout:
        return {
            "status": "CONNECTION ERROR",
            "message": "VirusTotal connection timed out. Try again."
        }

    except requests.exceptions.ConnectionError:
        return {
            "status": "CONNECTION ERROR",
            "message": "Could not connect to VirusTotal. Check your internet."
        }

    except Exception as e:
        return {
            "status": "ERROR",
            "message": str(e)
        }


# =========================================================
# URL DETECTION
# =========================================================

def extract_urls(text):
    pattern = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'
    return re.findall(pattern, text, flags=re.IGNORECASE)


def normalize_url(url):
    url = url.strip().rstrip(".,!?;:)")

    if url.lower().startswith("www."):
        url = "https://" + url

    return url


def url_risk_check(url):
    score = 0
    reasons = []

    url_lower = url.lower()

    suspicious_words = [
        "login", "verify", "verification", "account",
        "update", "secure", "bank", "wallet",
        "password", "otp", "free", "reward",
        "prize", "claim", "gift", "urgent"
    ]

    for word in suspicious_words:
        if word in url_lower:
            score += 1
            reasons.append(f"Suspicious keyword: {word}")

    if "@" in url:
        score += 3
        reasons.append("URL contains @ symbol")

    if len(url) > 100:
        score += 1
        reasons.append("Unusually long URL")

    if url.count("-") >= 3:
        score += 1
        reasons.append("Multiple hyphens detected")

    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()

        if not domain:
            score += 3
            reasons.append("Invalid or missing domain")

        if re.match(r"^\d+\.\d+\.\d+\.\d+$", domain):
            score += 3
            reasons.append("URL uses an IP address")

        if domain.endswith(".tk") or domain.endswith(".ml") or domain.endswith(".ga"):
            score += 2
            reasons.append("Unusual free domain")

        if parsed.scheme != "https":
            score += 1
            reasons.append("URL does not use HTTPS")

    except Exception:
        score += 2
        reasons.append("URL parsing issue")

    if score >= 5:
        risk = "HIGH RISK"
    elif score >= 2:
        risk = "SUSPICIOUS"
    else:
        risk = "LOW RISK"

    return risk, score, reasons


# =========================================================
# MESSAGE DETECTION
# =========================================================

def detect_message(text):
    text_lower = text.lower()

    scam_keywords = [
        "otp", "password", "bank account", "blocked",
        "urgent", "click here", "verify account",
        "won a prize", "lottery", "claim reward",
        "send money", "payment", "upi",
        "credit card", "debit card", "free gift",
        "limited time", "suspended", "kyc",
        "account will be blocked", "investment",
        "double your money", "refund"
    ]

    detected = [word for word in scam_keywords if word in text_lower]

    urls = extract_urls(text)

    score = len(detected)

    if urls:
        score += 2

    if any(word in text_lower for word in ["urgent", "immediately", "now"]):
        score += 1

    if any(word in text_lower for word in ["otp", "password", "send money"]):
        score += 2

    if score >= 5:
        risk = "HIGH RISK"
        result = "Potential Scam"
    elif score >= 2:
        risk = "SUSPICIOUS"
        result = "Suspicious Message"
    else:
        risk = "LOW RISK"
        result = "Likely Safe"

    return result, risk, detected, urls


# =========================================================
# UI STYLING
# =========================================================

st.markdown("""
<style>

.stApp {
    background-color: #0b1120;
    color: #f8fafc;
}

.block-container {
    padding-top: 1.5rem;
    padding-bottom: 2rem;
    max-width: 1200px;
}

h1, h2, h3, h4, p, label, li {
    color: #f8fafc !important;
}

.main-title {
    text-align: center;
    color: #38bdf8 !important;
    font-size: 42px;
    font-weight: 900;
}

.subtitle {
    text-align: center;
    color: #cbd5e1 !important;
    font-size: 17px;
}

.section-title {
    font-size: 24px;
    font-weight: bold;
    color: #60a5fa !important;
}

div[data-testid="stMetric"] {
    background: #172033;
    border: 1px solid #334155;
    padding: 18px;
    border-radius: 15px;
}

div[data-testid="stMetricLabel"] {
    color: #e2e8f0 !important;
}

div[data-testid="stMetricValue"] {
    color: #38bdf8 !important;
}

.stTextArea textarea {
    background-color: #172033 !important;
    color: #ffffff !important;
    border: 1px solid #64748b !important;
    font-size: 17px !important;
}

.stTextInput input {
    background-color: #172033 !important;
    color: #ffffff !important;
    font-size: 17px !important;
}

.stButton button {
    background: linear-gradient(90deg, #2563eb, #06b6d4);
    color: white !important;
    border-radius: 10px;
    border: none;
    font-weight: bold;
    min-height: 45px;
}

.stButton button:hover {
    background: linear-gradient(90deg, #1d4ed8, #0891b2);
}

.result-card {
    padding: 22px;
    border-radius: 16px;
    background: #172033;
    border: 1px solid #334155;
    margin-top: 10px;
}

.safe {
    color: #22c55e !important;
    font-size: 26px;
    font-weight: bold;
}

.warning {
    color: #facc15 !important;
    font-size: 26px;
    font-weight: bold;
}

.danger {
    color: #f87171 !important;
    font-size: 26px;
    font-weight: bold;
}

.small-text {
    color: #cbd5e1 !important;
    font-size: 15px;
}

hr {
    border-color: #334155;
}

</style>
""", unsafe_allow_html=True)


# =========================================================
# HEADER
# =========================================================

st.markdown(
    '<div class="main-title">🛡️ SCAMGUARD AI</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="subtitle">'
    'AI-Powered Scam Message & Fraud Link Detection'
    '</div>',
    unsafe_allow_html=True
)

st.markdown("---")


# =========================================================
# SIDEBAR
# =========================================================

st.sidebar.markdown("## 🛡️ SCAMGUARD AI")
st.sidebar.markdown("### Navigation")

page = st.sidebar.radio(
    "Select Page",
    [
        "Home",
        "Message Detection",
        "URL Detection",
        "History",
        "About"
    ]
)

st.sidebar.markdown("---")
st.sidebar.info(
    "Stay alert. Never share OTPs, passwords or banking details."
)


# =========================================================
# HOME
# =========================================================

if page == "Home":

    st.markdown("## 🏠 Dashboard")

    rows = get_history()

    total = len(rows)
    high = sum(1 for r in rows if r[4] == "HIGH RISK")
    suspicious = sum(1 for r in rows if r[4] == "SUSPICIOUS")
    low = sum(1 for r in rows if r[4] == "LOW RISK")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Scans", total)
    c2.metric("High Risk", high)
    c3.metric("Suspicious", suspicious)
    c4.metric("Low Risk", low)

    st.markdown("---")

    st.markdown("## 🔍 What can SCAMGUARD AI do?")

    c1, c2 = st.columns(2)

    with c1:
        st.markdown("""
        ### 📩 Message Analysis

        Detect suspicious words and scam patterns
        in SMS, WhatsApp messages and other text.
        """)

    with c2:
        st.markdown("""
        ### 🔗 Fraud Link Detection

        Analyse URLs and check them using
        VirusTotal when API access is configured.
        """)

    st.markdown("---")

    st.warning(
        "This tool is an educational prototype. "
        "A LOW RISK result does not guarantee that a message or URL is safe."
    )


# =========================================================
# MESSAGE DETECTION
# =========================================================

elif page == "Message Detection":

    st.markdown("## 📩 Scam Message Detection")

    text_input = st.text_area(
        "Paste your SMS / WhatsApp message here:",
        height=180,
        placeholder="Example: Your bank account will be blocked. Click here to verify..."
    )

    if st.button("🔍 Analyse Message", use_container_width=True):

        if not text_input.strip():
            st.warning("Please enter a message.")
        else:
            result, risk, detected, urls = detect_message(text_input)

            save_history(
                text_input,
                result,
                risk,
                "Message"
            )

            st.markdown("---")
            st.markdown("## 📊 Analysis Result")

            if risk == "HIGH RISK":
                st.markdown(
                    f'<div class="result-card"><div class="danger">'
                    f'🚨 {result}</div></div>',
                    unsafe_allow_html=True
                )

            elif risk == "SUSPICIOUS":
                st.markdown(
                    f'<div class="result-card"><div class="warning">'
                    f'⚠️ {result}</div></div>',
                    unsafe_allow_html=True
                )

            else:
                st.markdown(
                    f'<div class="result-card"><div class="safe">'
                    f'✅ {result}</div></div>',
                    unsafe_allow_html=True
                )

            st.markdown(f"### Risk Level: **{risk}**")

            if detected:
                st.markdown("### ⚠️ Suspicious Patterns")
                for item in detected:
                    st.write(f"• {item}")
            else:
                st.info("No matching scam keywords were detected.")

            if urls:
                st.markdown("### 🔗 Links Found")
                for url in urls:
                    st.code(url)

            st.markdown("---")
            st.markdown("### 💡 Safety Advice")

            if risk == "HIGH RISK":
                st.error(
                    "Do not share OTPs, passwords or banking details. "
                    "Avoid clicking links and verify through official sources."
                )
            elif risk == "SUSPICIOUS":
                st.warning(
                    "Verify the sender and message using an official source "
                    "before taking any action."
                )
            else:
                st.success(
                    "No strong scam patterns were found. "
                    "Still verify the sender before trusting the message."
                )


# =========================================================
# URL DETECTION
# =========================================================

elif page == "URL Detection":

    st.markdown("## 🔗 Fraud Link Detection")

    url_input = st.text_input(
        "Enter website URL:",
        placeholder="https://example.com"
    )

    if st.button("🛡️ Analyse URL", use_container_width=True):

        if not url_input.strip():
            st.warning("Please enter a URL.")
        else:

            url = normalize_url(url_input)

            if not re.match(r"^https?://", url, re.IGNORECASE):
                st.error("Please enter a valid HTTP or HTTPS URL.")
            else:

                risk, score, reasons = url_risk_check(url)

                save_history(
                    url,
                    "URL Analysis",
                    risk,
                    "URL"
                )

                st.markdown("---")
                st.markdown("## 📊 URL Analysis Result")

                if risk == "HIGH RISK":
                    st.markdown(
                        '<div class="danger">🚨 HIGH RISK</div>',
                        unsafe_allow_html=True
                    )
                elif risk == "SUSPICIOUS":
                    st.markdown(
                        '<div class="warning">⚠️ SUSPICIOUS</div>',
                        unsafe_allow_html=True
                    )
                else:
                    st.markdown(
                        '<div class="safe">✅ LOW RISK</div>',
                        unsafe_allow_html=True
                    )

                st.markdown("### 🔍 Local URL Analysis")

                st.write(f"**Risk Level:** {risk}")
                st.write(f"**Risk Score:** {score}")

                if reasons:
                    st.markdown("### ⚠️ Detected Indicators")
                    for reason in reasons:
                        st.write(f"• {reason}")
                else:
                    st.info("No basic URL warning patterns were detected.")

                st.markdown("---")
                st.markdown("## 🛡️ VirusTotal Report")

                with st.spinner("Checking VirusTotal..."):

                    vt = virustotal_check(url)

                if vt["status"] == "SUCCESS":

                    c1, c2, c3, c4 = st.columns(4)

                    c1.metric("Malicious", vt["malicious"])
                    c2.metric("Suspicious", vt["suspicious"])
                    c3.metric("Harmless", vt["harmless"])
                    c4.metric("Undetected", vt["undetected"])

                    if vt["malicious"] > 0:
                        st.error(
                            "🚨 VirusTotal detected malicious engines. "
                            "Do not open this URL."
                        )
                    elif vt["suspicious"] > 0:
                        st.warning(
                            "⚠️ VirusTotal reports suspicious detections."
                        )
                    else:
                        st.success(
                            "No malicious detections were returned "
                            "in this analysis."
                        )

                elif vt["status"] == "API KEY NOT CONFIGURED":
                    st.warning(
                        "API KEY NOT CONFIGURED. "
                        "Add your VirusTotal API key in Streamlit Secrets."
                    )

                else:
                    st.warning(vt.get("status", "Unknown status"))
                    st.write(vt.get("message", ""))

                st.markdown("---")
                st.markdown("### 💡 Safety Advice")

                st.warning(
                    "Never enter passwords, OTPs or banking information "
                    "on an unverified website. A clean report does not "
                    "guarantee that a link is safe."
                )


# =========================================================
# HISTORY
# =========================================================

elif page == "History":

    st.markdown("## 📜 Scan History")

    rows = get_history()

    if not rows:
        st.info("No scan history available.")
    else:

        c1, c2 = st.columns(2)

        c1.metric("Total Records", len(rows))

        if c2.button("🗑️ Clear History"):
            delete_history()
            st.success("History cleared.")
            st.rerun()

        st.markdown("---")

        for row in rows:

            record_id, timestamp, input_text, result, risk, input_type = row

            if risk == "HIGH RISK":
                icon = "🚨"
            elif risk == "SUSPICIOUS":
                icon = "⚠️"
            else:
                icon = "✅"

            with st.expander(
                f"{icon} {input_type} | {risk} | {timestamp}"
            ):

                st.markdown(f"**Input:** {input_text}")
                st.markdown(f"**Result:** {result}")
                st.markdown(f"**Risk:** {risk}")
                st.markdown(f"**Type:** {input_type}")


# =========================================================
# ABOUT
# =========================================================

elif page == "About":

    st.markdown("## ℹ️ About SCAMGUARD AI")

    st.markdown("""
    SCAMGUARD AI is a web application designed to help users
    identify potentially fraudulent messages and suspicious URLs.

    ### Features

    - Scam message pattern detection
    - Suspicious URL analysis
    - VirusTotal integration
    - Risk classification
    - Scan history
    - Dashboard statistics
    - Safety advice

    ### Technology Stack

    - Python
    - Streamlit
    - SQLite
    - Requests
    - VirusTotal API

    ### Disclaimer

    SCAMGUARD AI is an educational prototype.

    It cannot guarantee detection of every scam or malicious website.
    Always verify information using official sources.
    """)

st.markdown("---")

st.markdown(
    '<div class="subtitle">'
    '🛡️ SCAMGUARD AI | Stay Safe Online'
    '</div>',
    unsafe_allow_html=True
)

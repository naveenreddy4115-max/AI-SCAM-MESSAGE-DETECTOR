
import streamlit as st
import sqlite3
import re
import requests
import os
from datetime import datetime
from urllib.parse import urlparse

# =========================
# PAGE CONFIGURATION
# =========================
st.set_page_config(
    page_title="SCAMGUARD AI",
    page_icon="🛡️",
    layout="wide"
)

# =========================
# CLEAR, HIGH-CONTRAST DESIGN
# =========================
st.markdown("""
<style>
.stApp {
    background: linear-gradient(135deg, #090d1a, #10152b, #17102b);
    color: #ffffff;
}
html, body, [class*="css"], p, span, label, li {
    color: #f4f7ff !important;
}
h1, h2, h3, h4 {
    color: #ffffff !important;
    font-weight: 800 !important;
}
.main .block-container {
    padding-top: 2rem;
    padding-bottom: 3rem;
    max-width: 1200px;
}
div[data-testid="stMetric"] {
    background: #171f38;
    border: 1px solid #34456d;
    border-radius: 15px;
    padding: 20px;
}
div[data-testid="stMetric"] label {
    color: #dce5ff !important;
}
div[data-testid="stMetricValue"] {
    color: #ffffff !important;
}
.stTextArea textarea, .stTextInput input {
    background-color: #ffffff !important;
    color: #111827 !important;
    border: 2px solid #8da9ff !important;
    border-radius: 10px !important;
    font-size: 17px !important;
}
.stTextArea textarea::placeholder,
.stTextInput input::placeholder {
    color: #4b5563 !important;
}
.stButton button {
    background: linear-gradient(90deg, #2563eb, #7c3aed);
    color: #ffffff !important;
    border: none;
    border-radius: 10px;
    font-size: 17px;
    font-weight: bold;
    padding: 12px 24px;
}
.stButton button:hover {
    border: 2px solid #ffffff;
}
div[data-testid="stAlert"] p {
    color: #ffffff !important;
}
.result-card {
    padding: 22px;
    border-radius: 16px;
    margin: 12px 0;
    background: #18233c;
    border: 1px solid #475b85;
}
.safe-card {
    border-left: 8px solid #22c55e;
}
.warning-card {
    border-left: 8px solid #f59e0b;
}
.danger-card {
    border-left: 8px solid #ef4444;
}
.info-card {
    border-left: 8px solid #60a5fa;
}
.small-text {
    color: #e5e7eb !important;
    font-size: 16px;
}
hr {
    border-color: #64748b !important;
}
</style>
""", unsafe_allow_html=True)

# =========================
# DATABASE
# =========================
DB_FILE = "scam_history.db"

def init_db():
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            input_text TEXT,
            result TEXT,
            risk TEXT
        )
    """)

    conn.commit()
    conn.close()

def save_history(input_text, result, risk):
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()

    cur.execute("""
        INSERT INTO history (timestamp, input_text, result, risk)
        VALUES (?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        input_text,
        result,
        risk
    ))

    conn.commit()
    conn.close()

def get_history():
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()

    cur.execute("""
        SELECT timestamp, input_text, result, risk
        FROM history
        ORDER BY id DESC
    """)

    rows = cur.fetchall()
    conn.close()
    return rows

def get_stats():
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) FROM history")
    total = cur.fetchone()[0]

    cur.execute("SELECT COUNT(*) FROM history WHERE risk='HIGH RISK'")
    high = cur.fetchone()[0]

    cur.execute("SELECT COUNT(*) FROM history WHERE risk='SUSPICIOUS'")
    suspicious = cur.fetchone()[0]

    cur.execute("SELECT COUNT(*) FROM history WHERE risk='LOW RISK'")
    low = cur.fetchone()[0]

    conn.close()
    return total, high, suspicious, low

def clear_history():
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("DELETE FROM history")
    conn.commit()
    conn.close()

init_db()

# =========================
# API KEY
# =========================
def get_vt_key():
    try:
        return st.secrets.get("VIRUSTOTAL_API_KEY", "")
    except Exception:
        return os.getenv("VIRUSTOTAL_API_KEY", "")

# =========================
# MESSAGE ANALYSIS
# =========================
SCAM_WORDS = [
    "urgent", "verify your account", "account blocked",
    "account suspended", "click here", "claim now",
    "lottery", "winner", "won prize", "free gift",
    "send otp", "share otp", "otp", "password",
    "bank details", "credit card", "debit card",
    "kyc", "update kyc", "immediately", "limited time",
    "pay now", "payment required", "refund",
    "upi", "investment opportunity", "double your money",
    "job offer", "processing fee", "parcel",
    "customs fee", "login now"
]

def extract_urls(text):
    pattern = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'
    return re.findall(pattern, text, re.IGNORECASE)

def analyze_message(text):
    lower_text = text.lower()
    score = 0
    reasons = []

    for word in SCAM_WORDS:
        if word in lower_text:
            score += 1
            reasons.append("Suspicious phrase: " + word)

    urls = extract_urls(text)

    if urls:
        score += 2
        reasons.append("Contains a web link")

    if re.search(r'\b\d{4,6}\b', text) and any(
        x in lower_text for x in ["otp", "verify", "bank", "account"]
    ):
        score += 2
        reasons.append("Possible OTP or verification manipulation")

    if any(x in lower_text for x in [
        "send money", "transfer money", "pay fee", "payment",
        "deposit", "upi id"
    ]):
        score += 2
        reasons.append("Money or payment request detected")

    if any(x in lower_text for x in [
        "http://", "bit.ly", "tinyurl", "t.co", "cutt.ly"
    ]):
        score += 2
        reasons.append("Potentially risky URL format")

    if score >= 5:
        risk = "HIGH RISK"
        result = "This message has multiple scam indicators."
    elif score >= 2:
        risk = "SUSPICIOUS"
        result = "This message contains suspicious indicators."
    else:
        risk = "LOW RISK"
        result = "Few scam indicators were detected."

    return risk, result, reasons, urls, score

# =========================
# VIRUSTOTAL
# =========================
def virustotal_check(url):
    key = get_vt_key()

    if not key:
        return {
            "status": "API KEY NOT CONFIGURED",
            "details": "Configure the VirusTotal API key in Streamlit Secrets."
        }

    headers = {"x-apikey": key}

    try:
        submit_response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            data={"url": url},
            headers=headers,
            timeout=20
        )

        if submit_response.status_code not in (200, 201):
            return {
                "status": "CONNECTION ERROR",
                "details": "VirusTotal returned HTTP " +
                str(submit_response.status_code)
            }

        analysis_id = submit_response.json().get("data", {}).get("id")

        if not analysis_id:
            return {
                "status": "ANALYSIS ERROR",
                "details": "Could not obtain analysis ID."
            }

        report_response = requests.get(
            "https://www.virustotal.com/api/v3/analyses/" + analysis_id,
            headers=headers,
            timeout=20
        )

        if report_response.status_code != 200:
            return {
                "status": "REPORT PENDING",
                "details": "URL submitted, but the report is not ready yet."
            }

        report = report_response.json()
        stats = report.get("data", {}).get("attributes", {}).get(
            "stats", {}
        )

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)

        if malicious > 0:
            status = "MALICIOUS"
        elif suspicious > 0:
            status = "SUSPICIOUS"
        else:
            status = "NO MALICIOUS DETECTIONS"

        return {
            "status": status,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "details": "VirusTotal analysis statistics"
        }

    except requests.exceptions.Timeout:
        return {
            "status": "CONNECTION TIMEOUT",
            "details": "VirusTotal did not respond in time."
        }

    except requests.exceptions.RequestException:
        return {
            "status": "CONNECTION ERROR",
            "details": "Could not connect to VirusTotal."
        }

    except Exception as e:
        return {
            "status": "ERROR",
            "details": str(e)
        }

# =========================
# HEADER
# =========================
st.markdown("""
<div style="text-align:center;padding:15px 0 25px 0;">
    <h1 style="font-size:46px;color:#8b9cff;">
        🛡️ SCAMGUARD AI
    </h1>
    <p style="font-size:20px;color:#ffffff;">
        AI-Powered Scam Message & Fraud Link Detection
    </p>
    <p style="font-size:16px;color:#dbeafe;">
        Detect suspicious messages and analyse potentially dangerous links.
    </p>
</div>
""", unsafe_allow_html=True)

st.divider()

# =========================
# DASHBOARD
# =========================
st.markdown("## 🏠 Dashboard")

total, high, suspicious, low = get_stats()

c1, c2, c3, c4 = st.columns(4)

c1.metric("Total Scans", total)
c2.metric("High Risk", high)
c3.metric("Suspicious", suspicious)
c4.metric("Low Risk", low)

st.divider()

# =========================
# INTRODUCTION
# =========================
st.markdown("## 🔍 What can SCAMGUARD AI do?")

c1, c2 = st.columns(2)

with c1:
    st.markdown("""
    <div class="result-card info-card">
        <h3>📩 Message Analysis</h3>
        <p class="small-text">
        Detect suspicious words and scam patterns in SMS,
        WhatsApp messages and other text.
        </p>
    </div>
    """, unsafe_allow_html=True)

with c2:
    st.markdown("""
    <div class="result-card info-card">
        <h3>🔗 Fraud Link Detection</h3>
        <p class="small-text">
        Identify links and check them using VirusTotal
        when API access is configured.
        </p>
    </div>
    """, unsafe_allow_html=True)

st.divider()

# =========================
# MESSAGE ANALYSIS
# =========================
st.markdown("## 📩 Message Analysis")

message = st.text_area(
    "Paste a message to check",
    placeholder="Paste your SMS, WhatsApp message or suspicious text here...",
    height=170,
    key="message_input"
)

if st.button("🔍 ANALYSE MESSAGE", key="analyse_message"):
    if not message.strip():
        st.warning("Please enter a message first.")

    else:
        risk, result, reasons, urls, score = analyze_message(message)

        save_history(message, result, risk)

        st.markdown("### 📊 Analysis Result")

        if risk == "HIGH RISK":
            st.markdown("""
            <div class="result-card danger-card">
                <h2 style="color:#ff6b6b;">🚨 HIGH RISK</h2>
                <p style="font-size:20px;color:white;">
                Multiple scam indicators detected.
                </p>
            </div>
            """, unsafe_allow_html=True)

        elif risk == "SUSPICIOUS":
            st.markdown("""
            <div class="result-card warning-card">
                <h2 style="color:#ffc857;">⚠️ SUSPICIOUS</h2>
                <p style="font-size:20px;color:white;">
                This message may be risky.
                </p>
            </div>
            """, unsafe_allow_html=True)

        else:
            st.markdown("""
            <div class="result-card safe-card">
                <h2 style="color:#4ade80;">✅ LOW RISK</h2>
                <p style="font-size:20px;color:white;">
                Few scam indicators detected.
                </p>
            </div>
            """, unsafe_allow_html=True)

        st.markdown("### 📝 Explanation")
        st.write(result)

        if reasons:
            st.markdown("### ⚠️ Detected Indicators")
            for reason in reasons:
                st.markdown("- " + reason)
        else:
            st.info("No matching suspicious indicators were detected.")

        st.markdown("### 🔗 Detected URLs")

        if urls:
            for link in urls:
                st.code(link)
        else:
            st.write("No URLs found in this message.")

        st.caption("Risk score: " + str(score))

        st.success("Analysis saved to scan history.")

st.divider()

# =========================
# FRAUD LINK DETECTION
# =========================
st.markdown("## 🔗 Fraud Link Detection")

url_input = st.text_input(
    "Enter a website URL",
    placeholder="https://example.com"
)

if st.button("🛡️ CHECK LINK", key="check_link"):

    if not url_input.strip():
        st.warning("Please enter a URL.")

    else:
        url = url_input.strip()

        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        parsed = urlparse(url)

        if not parsed.netloc or "." not in parsed.netloc:
            st.error("Please enter a valid website URL.")

        else:
            st.markdown("### 📊 URL Analysis")

            st.write("**Submitted URL:**")
            st.code(url)

            vt_result = virustotal_check(url)

            status = vt_result.get("status", "UNKNOWN")

            if status == "MALICIOUS":
                st.markdown("""
                <div class="result-card danger-card">
                    <h2>🚨 MALICIOUS URL</h2>
                    <p>VirusTotal detected malicious engines.</p>
                </div>
                """, unsafe_allow_html=True)

            elif status == "SUSPICIOUS":
                st.markdown("""
                <div class="result-card warning-card">
                    <h2>⚠️ SUSPICIOUS URL</h2>
                    <p>VirusTotal detected suspicious engines.</p>
                </div>
                """, unsafe_allow_html=True)

            elif status == "NO MALICIOUS DETECTIONS":
                st.markdown("""
                <div class="result-card safe-card">
                    <h2>✅ NO MALICIOUS DETECTIONS</h2>
                    <p>No malicious detections in this analysis.</p>
                </div>
                """, unsafe_allow_html=True)

            else:
                st.markdown("""
                <div class="result-card warning-card">
                    <h2>ℹ️ REPORT STATUS</h2>
                </div>
                """, unsafe_allow_html=True)

            st.markdown("### 🛡️ VirusTotal Report")

            if "malicious" in vt_result:
                r1, r2, r3, r4 = st.columns(4)

                r1.metric("Malicious", vt_result["malicious"])
                r2.metric("Suspicious", vt_result["suspicious"])
                r3.metric("Harmless", vt_result["harmless"])
                r4.metric("Undetected", vt_result["undetected"])

            else:
                st.info(vt_result.get("details", "Report unavailable."))

            save_history(
                url,
                "VirusTotal: " + status,
                "HIGH RISK" if status == "MALICIOUS"
                else "SUSPICIOUS" if status == "SUSPICIOUS"
                else "LOW RISK" if status == "NO MALICIOUS DETECTIONS"
                else "SUSPICIOUS"
            )

            st.caption(
                "VirusTotal results may be incomplete. "
                "A clean result does not guarantee a safe website."
            )

st.divider()

# =========================
# SCAN HISTORY
# =========================
st.markdown("## 📚 Scan History")

history = get_history()

if not history:
    st.info("No scans available yet.")

else:
    for item in history:
        timestamp, input_text, result, risk = item

        with st.expander("🕒 " + str(timestamp) + " | " + risk):

            st.markdown("**Input:**")
            st.code(str(input_text))

            st.markdown("**Result:**")
            st.write(result)

            if risk == "HIGH RISK":
                st.error("HIGH RISK")
            elif risk == "SUSPICIOUS":
                st.warning("SUSPICIOUS")
            else:
                st.success("LOW RISK")

if st.button("🗑️ CLEAR HISTORY"):
    clear_history()
    st.success("History cleared.")
    st.rerun()

# =========================
# FOOTER
# =========================
st.divider()

st.markdown("""
<div style="text-align:center;padding:15px;">
    <p style="font-size:18px;color:#ffffff;">
        🛡️ SCAMGUARD AI | Stay Safe Online
    </p>
    <p style="font-size:14px;color:#d1d5db;">
        Educational prototype. This tool cannot guarantee
        detection of every scam or malicious link.
    </p>
</div>
""", unsafe_allow_html=True)

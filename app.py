import streamlit as st
import requests
import sqlite3
import re
import csv
import io
from datetime import datetime
from urllib.parse import urlparse

# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="SCAMGUARD AI",
    page_icon="🛡️",
    layout="wide"
)

# ---------------- CUSTOM UI ----------------

st.markdown("""
<style>
.stApp {
    background: #08111f;
    color: #f1f5f9;
}
[data-testid="stSidebar"] {
    background: #101b2d;
}
h1, h2, h3, h4, p, label {
    color: #f1f5f9 !important;
}
.card {
    background: #111c2e;
    border: 1px solid #293b55;
    padding: 18px;
    border-radius: 14px;
    margin-bottom: 12px;
}
.safe {
    background: #102c24;
    border-left: 6px solid #22c55e;
    padding: 18px;
    border-radius: 10px;
    color: #eafff2;
}
.warning {
    background: #332817;
    border-left: 6px solid #f59e0b;
    padding: 18px;
    border-radius: 10px;
    color: #fff8e7;
}
.danger {
    background: #351b25;
    border-left: 6px solid #ef4444;
    padding: 18px;
    border-radius: 10px;
    color: #fff0f0;
}
.info-box {
    background: #14253a;
    border-left: 6px solid #38bdf8;
    padding: 18px;
    border-radius: 10px;
    color: #eff8ff;
}
.vt-box {
    background: #101c30;
    border: 1px solid #344767;
    padding: 18px;
    border-radius: 14px;
    color: #ffffff;
}
.vt-green {
    background: #123426;
    border-left: 6px solid #22c55e;
    padding: 16px;
    border-radius: 10px;
    color: #edfff5;
}
.vt-orange {
    background: #382b16;
    border-left: 6px solid #f59e0b;
    padding: 16px;
    border-radius: 10px;
    color: #fff8e9;
}
.vt-red {
    background: #3b1922;
    border-left: 6px solid #ef4444;
    padding: 16px;
    border-radius: 10px;
    color: #fff1f2;
}
.vt-blue {
    background: #152a43;
    border-left: 6px solid #38bdf8;
    padding: 16px;
    border-radius: 10px;
    color: #eff8ff;
}
div.stButton > button {
    background: #2563eb;
    color: white;
    border-radius: 10px;
    border: none;
    min-height: 45px;
    font-weight: bold;
}
div.stButton > button:hover {
    background: #1d4ed8;
    color: white;
}
</style>
""", unsafe_allow_html=True)

# ---------------- DATABASE ----------------

DB_NAME = "scam_history.db"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            content TEXT,
            result TEXT,
            score INTEGER,
            risk TEXT,
            urls TEXT
        )
    """)
    conn.commit()
    conn.close()

def save_history(content, result, score, risk, urls):
    conn = sqlite3.connect(DB_NAME)
    conn.execute("""
        INSERT INTO history(timestamp, content, result, score, risk, urls)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        content,
        result,
        score,
        risk,
        ", ".join(urls)
    ))
    conn.commit()
    conn.close()

def get_history():
    conn = sqlite3.connect(DB_NAME)
    rows = conn.execute("""
        SELECT id, timestamp, content, result, score, risk, urls
        FROM history ORDER BY id DESC
    """).fetchall()
    conn.close()
    return rows

def clear_history():
    conn = sqlite3.connect(DB_NAME)
    conn.execute("DELETE FROM history")
    conn.commit()
    conn.close()

init_db()

# ---------------- API KEY ----------------

def get_vt_key():
    try:
        return st.secrets.get("VIRUSTOTAL_API_KEY", "")
    except Exception:
        return ""

# ---------------- URL EXTRACTION ----------------

def extract_urls(text):
    pattern = r'https?://[^\s<>"\'()]+|www\.[^\s<>"\'()]+'
    found = re.findall(pattern, text, flags=re.IGNORECASE)

    cleaned = []
    for url in found:
        url = url.rstrip(".,!?;:")
        if url not in cleaned:
            cleaned.append(url)

    return cleaned

def normalize_url(url):
    if url.startswith("www."):
        return "https://" + url
    return url

# ---------------- SCAM DETECTION ----------------

SCAM_WORDS = [
    "urgent", "immediately", "verify your account",
    "account blocked", "account suspended", "password",
    "otp", "click here", "claim prize", "won",
    "winner", "lottery", "bank account", "kyc",
    "update kyc", "limited time", "refund",
    "payment pending", "send money", "transfer money",
    "gift card", "crypto", "investment opportunity",
    "your account will be blocked", "verify now",
    "free reward", "job offer", "processing fee",
    "pay fee", "confirm identity", "login",
    "security alert", "suspended account"
]

def analyse_message(text):
    score = 0
    reasons = []

    text_lower = text.lower()

    for word in SCAM_WORDS:
        if word in text_lower:
            score += 8
            reasons.append("Suspicious phrase: " + word)

    urls = extract_urls(text)

    for url in urls:
        parsed = urlparse(normalize_url(url))
        domain = parsed.netloc.lower()

        if not domain:
            score += 10
            reasons.append("Unusual URL format")

        if any(x in domain for x in [
            "bit.ly", "tinyurl", "t.co", "cutt.ly",
            "goo.gl", "is.gd", "rb.gy"
        ]):
            score += 15
            reasons.append("Shortened URL detected")

        if any(x in domain for x in [
            "login", "verify", "secure", "bank",
            "account", "update", "support"
        ]):
            score += 10
            reasons.append("Suspicious domain wording")

        if re.search(r'\d+\.\d+\.\d+\.\d+', domain):
            score += 25
            reasons.append("IP address used instead of domain")

        if domain.count("-") >= 2:
            score += 10
            reasons.append("Domain contains multiple hyphens")

        if domain.endswith((".xyz", ".top", ".click", ".work", ".loan")):
            score += 15
            reasons.append("Unusual domain extension")

    if re.search(r'\b\d{4,8}\b', text):
        if any(word in text_lower for word in ["otp", "pin", "password"]):
            score += 10
            reasons.append("Possible OTP/PIN request")

    if re.search(r'!!+', text) or re.search(r'\$\$\+', text):
        score += 5
        reasons.append("Excessive punctuation")

    score = min(score, 100)

    if score >= 60:
        risk = "HIGH RISK"
        result = "Potential Scam"
    elif score >= 30:
        risk = "SUSPICIOUS"
        result = "Suspicious Message"
    else:
        risk = "LOW RISK"
        result = "Likely Safe"

    return score, risk, result, reasons, urls

# ---------------- VIRUSTOTAL ----------------

def virustotal_check(url):
    key = get_vt_key()

    if not key:
        return {
            "status": "API KEY NOT CONFIGURED",
            "kind": "blue",
            "details": "VirusTotal API key was not found in Streamlit Secrets."
        }

    headers = {"x-apikey": key}

    try:
        submit_response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            data={"url": normalize_url(url)},
            headers=headers,
            timeout=25
        )

        if submit_response.status_code == 401:
            return {
                "status": "API KEY ERROR",
                "kind": "orange",
                "details": "VirusTotal rejected the API key. Check your key."
            }

        if submit_response.status_code == 429:
            return {
                "status": "RATE LIMIT",
                "kind": "orange",
                "details": "VirusTotal request limit reached. Try later."
            }

        if submit_response.status_code not in (200, 201):
            return {
                "status": "SUBMISSION FAILED",
                "kind": "orange",
                "details": f"VirusTotal returned HTTP {submit_response.status_code}."
            }

        analysis_id = submit_response.json().get("data", {}).get("id")

        if not analysis_id:
            return {
                "status": "ANALYSIS ID MISSING",
                "kind": "orange",
                "details": "VirusTotal did not return an analysis ID."
            }

        analysis_response = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers=headers,
            timeout=25
        )

        if analysis_response.status_code != 200:
            return {
                "status": "REPORT PENDING",
                "kind": "blue",
                "details": "The URL was submitted, but the report is not ready yet. Try again shortly."
            }

        analysis = analysis_response.json()
        stats = analysis.get("data", {}).get("attributes", {}).get("stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)

        if malicious > 0:
            status = "MALICIOUS"
            kind = "red"
            details = "VirusTotal security vendors detected this URL as malicious."
        elif suspicious > 0:
            status = "SUSPICIOUS"
            kind = "orange"
            details = "Some security vendors flagged this URL as suspicious."
        elif harmless > 0:
            status = "NO MALICIOUS DETECTIONS"
            kind = "green"
            details = "No malicious detections in this analysis. This does not guarantee safety."
        else:
            status = "NO CLEAR RESULT"
            kind = "blue"
            details = "No definitive result was available in this analysis."

        return {
            "status": status,
            "kind": kind,
            "details": details,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected
        }

    except requests.exceptions.Timeout:
        return {
            "status": "TIMEOUT",
            "kind": "orange",
            "details": "VirusTotal took too long to respond. Try again."
        }

    except requests.exceptions.ConnectionError:
        return {
            "status": "CONNECTION ERROR",
            "kind": "orange",
            "details": "Could not connect to VirusTotal. Check your internet connection."
        }

    except Exception as e:
        return {
            "status": "ERROR",
            "kind": "orange",
            "details": f"An unexpected error occurred: {str(e)[:200]}"
        }

# ---------------- VT REPORT UI ----------------

def show_vt_report(report):
    kind = report.get("kind", "blue")

    class_name = {
        "green": "vt-green",
        "orange": "vt-orange",
        "red": "vt-red",
        "blue": "vt-blue"
    }.get(kind, "vt-blue")

    st.markdown(
        f"""
        <div class="{class_name}">
            <h3>{report.get("status", "UNKNOWN")}</h3>
            <p>{report.get("details", "")}</p>
        </div>
        """,
        unsafe_allow_html=True
    )

    if "malicious" in report:
        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Malicious", report["malicious"])
        c2.metric("Suspicious", report["suspicious"])
        c3.metric("Harmless", report["harmless"])
        c4.metric("Undetected", report["undetected"])

# ---------------- SIDEBAR ----------------

st.sidebar.markdown("# 🛡️ SCAMGUARD AI")
st.sidebar.caption("AI Scam Message & Fraud Link Detector")

page = st.sidebar.radio(
    "Navigation",
    ["Home", "History", "Dashboard", "About"]
)

st.sidebar.markdown("---")
st.sidebar.caption("Stay alert. Verify before you trust.")

# ---------------- HOME ----------------

if page == "Home":

    st.markdown("# 🛡️ SCAMGUARD AI")
    st.markdown("### AI Scam Message & Fraud Link Detector")

    st.markdown("""
    <div class="info-box">
        Analyze suspicious messages and URLs to identify potential scam patterns.
    </div>
    """, unsafe_allow_html=True)

    st.markdown("---")

    message = st.text_area(
        "Paste your message or suspicious link here",
        height=220,
        placeholder="Paste SMS, WhatsApp message, email text or suspicious URL..."
    )

    if st.button("🔍 ANALYZE MESSAGE", use_container_width=True):

        if not message.strip():
            st.warning("Please enter a message or URL.")
        else:
            score, risk, result, reasons, urls = analyse_message(message)

            vt_reports = []

            for url in urls:
                report = virustotal_check(url)
                vt_reports.append((url, report))

                if report.get("kind") == "red":
                    score = max(score, 85)

                if report.get("kind") == "orange" and report.get("status") == "SUSPICIOUS":
                    score = max(score, 60)

            score = min(score, 100)

            if score >= 60:
                risk = "HIGH RISK"
                result = "Potential Scam"
            elif score >= 30:
                risk = "SUSPICIOUS"
                result = "Suspicious Message"
            else:
                risk = "LOW RISK"
                result = "Likely Safe"

            save_history(message, result, score, risk, urls)

            st.markdown("---")
            st.markdown("## Analysis Result")

            if risk == "HIGH RISK":
                st.markdown(
                    f'<div class="danger"><h2>🚨 {result}</h2>'
                    f'<h3>Risk Score: {score}/100</h3></div>',
                    unsafe_allow_html=True
                )
            elif risk == "SUSPICIOUS":
                st.markdown(
                    f'<div class="warning"><h2>⚠️ {result}</h2>'
                    f'<h3>Risk Score: {score}/100</h3></div>',
                    unsafe_allow_html=True
                )
            else:
                st.markdown(
                    f'<div class="safe"><h2>✅ {result}</h2>'
                    f'<h3>Risk Score: {score}/100</h3></div>',
                    unsafe_allow_html=True
                )

            st.progress(score / 100)

            st.markdown("### Risk Score")
            st.metric("Risk", f"{score}/100", risk)

            if reasons:
                st.markdown("### ⚠️ Detection Reasons")
                for reason in sorted(set(reasons)):
                    st.warning(reason)
            else:
                st.info("No obvious scam indicators were detected by the basic checks.")

            if urls:
                st.markdown("### 🔗 Detected URLs")

                for url in urls:
                    st.code(url)

                st.markdown("### 🛡️ VirusTotal Report")

                for url, report in vt_reports:
                    st.markdown(f"#### URL: {url}")
                    show_vt_report(report)

            else:
                st.markdown("### 🛡️ VirusTotal Report")
                st.info("No URL found in this message to submit to VirusTotal.")

            st.markdown("### 💡 Safety Advice")

            if risk == "HIGH RISK":
                st.error(
                    "Avoid clicking links, sharing OTPs, passwords or making payments. "
                    "Verify with official sources."
                )
            elif risk == "SUSPICIOUS":
                st.warning(
                    "Be careful. Verify the sender and website through official channels."
                )
            else:
                st.success(
                    "No obvious scam patterns were detected. "
                    "Still verify messages before sharing personal information."
                )

            st.caption(
                "SCAMGUARD AI is an educational prototype. "
                "It cannot guarantee the detection of every scam."
            )

# ---------------- HISTORY ----------------

elif page == "History":

    st.markdown("# 📜 Analysis History")

    rows = get_history()

    if not rows:
        st.info("No analysis history yet.")
    else:

        search = st.text_input("🔎 Search history")

        filtered = rows

        if search:
            filtered = [
                row for row in rows
                if search.lower() in str(row[2]).lower()
                or search.lower() in str(row[3]).lower()
                or search.lower() in str(row[5]).lower()
            ]

        st.write(f"Records: {len(filtered)}")

        for row in filtered:
            record_id, timestamp, content, result, score, risk, urls = row

            with st.expander(f"{timestamp} | {risk} | {score}/100"):
                st.write("**Message:**")
                st.write(content)
                st.write("**Result:**", result)
                st.write("**Risk Score:**", score)
                st.write("**Risk Level:**", risk)
                st.write("**URLs:**", urls or "No URLs")

        st.markdown("---")

        csv_buffer = io.StringIO()
        writer = csv.writer(csv_buffer)

        writer.writerow([
            "ID", "Timestamp", "Message",
            "Result", "Score", "Risk", "URLs"
        ])

        writer.writerows(filtered)

        st.download_button(
            "📥 Download History CSV",
            csv_buffer.getvalue(),
            file_name="scam_history.csv",
            mime="text/csv",
            use_container_width=True
        )

        if st.button("🗑️ Clear History"):
            clear_history()
            st.success("History cleared.")
            st.rerun()

# ---------------- DASHBOARD ----------------

elif page == "Dashboard":

    st.markdown("# 📊 Dashboard")

    rows = get_history()

    total = len(rows)
    high = sum(1 for row in rows if row[5] == "HIGH RISK")
    suspicious = sum(1 for row in rows if row[5] == "SUSPICIOUS")
    low = sum(1 for row in rows if row[5] == "LOW RISK")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Analyses", total)
    c2.metric("High Risk", high)
    c3.metric("Suspicious", suspicious)
    c4.metric("Low Risk", low)

    st.markdown("---")

    if total > 0:

        st.markdown("### Risk Distribution")

        st.bar_chart({
            "Count": {
                "High Risk": high,
                "Suspicious": suspicious,
                "Low Risk": low
            }
        })

        st.markdown("### Recent Activity")

        for row in rows[:10]:
            st.markdown(
                f"""
                <div class="card">
                    <b>{row[1]}</b><br>
                    <b>Risk:</b> {row[5]}<br>
                    <b>Score:</b> {row[4]}/100<br>
                    <b>Result:</b> {row[3]}
                </div>
                """,
                unsafe_allow_html=True
            )

    else:
        st.info("Analyze messages to view statistics.")

# ---------------- ABOUT ----------------

elif page == "About":

    st.markdown("# ℹ️ About SCAMGUARD AI")

    st.markdown("""
    <div class="card">
    <h3>SCAMGUARD AI</h3>

    SCAMGUARD AI is an educational web application designed to help users
    recognize suspicious messages and potentially fraudulent links.

    <br><br>

    <b>Features:</b>

    <ul>
        <li>Message scam pattern analysis</li>
        <li>Suspicious phrase detection</li>
        <li>URL detection</li>
        <li>VirusTotal link analysis</li>
        <li>Risk scoring</li>
        <li>Analysis history</li>
        <li>Dashboard statistics</li>
        <li>CSV export</li>
    </ul>

    <br>

    <b>Technology:</b> Python, Streamlit, SQLite, VirusTotal API

    </div>
    """, unsafe_allow_html=True)

    st.warning(
        "This application is an educational prototype and is not a guarantee "
        "that a message or link is safe or malicious."
    )

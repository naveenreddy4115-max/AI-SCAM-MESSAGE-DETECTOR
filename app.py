import streamlit as st
import sqlite3
import re
import csv
import io
import requests
from datetime import datetime

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

# =========================
# PAGE CONFIG
# =========================
st.set_page_config(
    page_title="SCAMGUARD AI",
    page_icon="🛡️",
    layout="wide"
)

# =========================
# CSS
# =========================
st.markdown("""
<style>
.stApp {
    background: #0b1120;
    color: #f8fafc;
}
[data-testid="stSidebar"] {
    background: #111827;
}
h1, h2, h3, h4, p, label, li {
    color: #f8fafc !important;
}
.stMarkdown, .stCaption {
    color: #f8fafc !important;
}
.stTextArea textarea, .stTextInput input {
    background-color: #172033 !important;
    color: #ffffff !important;
    border: 1px solid #475569 !important;
}
div[data-testid="stMetric"] {
    background: #182338;
    border: 1px solid #334155;
    padding: 15px;
    border-radius: 12px;
}
.stButton button {
    background: #2563eb;
    color: #ffffff;
    border-radius: 8px;
    border: none;
}
.stButton button:hover {
    background: #1d4ed8;
    color: #ffffff;
}
div[data-testid="stProgress"] {
    background: #334155;
}
hr {
    border-color: #334155;
}
</style>
""", unsafe_allow_html=True)

# =========================
# DATABASE
# =========================
DB = "scam_history_v5.db"

def init_db():
    conn = sqlite3.connect(DB)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            message TEXT,
            prediction TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            vt_result TEXT
        )
    """)
    conn.commit()
    conn.close()

def save_analysis(message, prediction, score, level, vt_result):
    conn = sqlite3.connect(DB)
    conn.execute("""
        INSERT INTO history
        (timestamp, message, prediction, risk_score, risk_level, vt_result)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        message,
        prediction,
        score,
        level,
        vt_result
    ))
    conn.commit()
    conn.close()

def get_history():
    conn = sqlite3.connect(DB)
    data = conn.execute(
        "SELECT * FROM history ORDER BY id DESC"
    ).fetchall()
    conn.close()
    return data

init_db()

# =========================
# ML TRAINING DATA
# =========================
scam_messages = [
    "Your account has been blocked verify immediately",
    "You won a lottery claim your prize now",
    "Send OTP to verify your bank account",
    "Urgent click this link to receive money",
    "Your KYC expired update immediately",
    "Congratulations you won a free gift",
    "Pay processing fee to receive your reward",
    "Your account will be suspended click now",
    "Send money immediately to unlock your prize",
    "Your bank account requires urgent verification",
    "Click the link and enter your password",
    "You have won a cash reward",
    "Your parcel is blocked pay customs fee",
    "Your electricity will be disconnected pay now",
    "Share OTP to complete transaction",
    "Free recharge available claim today",
    "Verify your account using this link",
    "Your ATM card is blocked update details",
    "Urgent payment required to avoid penalty",
    "Congratulations claim your exclusive reward"
]

safe_messages = [
    "Meeting scheduled for tomorrow morning",
    "Hello how are you doing today",
    "Your appointment is confirmed",
    "The class starts at nine o clock",
    "Please send the assignment by evening",
    "Happy birthday have a wonderful day",
    "The project meeting is postponed",
    "Thank you for your help",
    "Lunch is ready come home",
    "Your order has been delivered",
    "Please call me when you are free",
    "We will meet at the college tomorrow",
    "Your train ticket booking is confirmed",
    "The weather is nice today",
    "Please review the attached document",
    "Your payment was successfully completed",
    "The examination schedule is published",
    "Your application has been received",
    "Have a nice day",
    "I will reach the office soon"
]

training_texts = scam_messages + safe_messages
training_labels = (
    ["SCAM"] * len(scam_messages)
    + ["SAFE"] * len(safe_messages)
)

# =========================
# MODEL
# =========================
@st.cache_resource
def load_model():
    model = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2))),
        ("classifier", LogisticRegression(max_iter=1000))
    ])
    model.fit(training_texts, training_labels)
    return model

model = load_model()

# =========================
# SCAM DETECTION
# =========================
suspicious_words = [
    "urgent", "verify", "otp", "blocked", "suspended",
    "lottery", "prize", "winner", "free gift", "claim",
    "click", "password", "bank account", "kyc",
    "processing fee", "immediately", "cash reward",
    "unlock", "limited time", "send money", "update now"
]

url_pattern = r"https?://[^\s]+|www\.[^\s]+"

def analyze_message(message):

    probabilities = model.predict_proba([message])[0]
    classes = model.classes_

    scam_probability = probabilities[
        list(classes).index("SCAM")
    ]

    score = int(scam_probability * 100)

    detected_words = [
        word for word in suspicious_words
        if word in message.lower()
    ]

    urls = re.findall(url_pattern, message)

    if detected_words:
        score += min(15, len(detected_words) * 3)

    if urls:
        score += 10

    if re.search(r"\b(otp|password|pin)\b", message.lower()):
        score += 10

    score = min(score, 100)

    if score >= 70:
        level = "HIGH RISK"
        prediction = "SCAM"

    elif score >= 40:
        level = "MEDIUM RISK"
        prediction = "SUSPICIOUS"

    else:
        level = "LOW RISK"
        prediction = "LIKELY SAFE"

    return prediction, score, level, detected_words, urls

# =========================
# VIRUSTOTAL
# =========================
def get_vt_key():
    try:
        return st.secrets.get("VIRUSTOTAL_API_KEY", "")
    except Exception:
        return ""

def virustotal_check(url):

    key = get_vt_key()

    if not key:
        return {
            "status": "API KEY NOT CONFIGURED"
        }

    headers = {"x-apikey": key}

    try:
        # Submit URL to VirusTotal
        submit_response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            data={"url": url},
            headers=headers,
            timeout=20
        )

        if submit_response.status_code not in (200, 201):
            return {
                "status": f"API ERROR: {submit_response.status_code}"
            }

        # URL identifier (URL-safe Base64 without padding)
        url_id = requests.utils.urlsafe_base64_encode(
            url.encode()
        ).decode().rstrip("=")

        # Retrieve analysis report
        report_response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=20
        )

        if report_response.status_code != 200:
            return {
                "status": "REPORT NOT AVAILABLE YET"
            }

        stats = report_response.json()["data"]["attributes"][
            "last_analysis_stats"
        ]

        return {
            "status": "SUCCESS",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0)
        }

    except Exception as e:
        return {
            "status": "CONNECTION ERROR"
        }

# =========================
# VIRUSTOTAL DISPLAY
# =========================
def display_vt_report(result):

    if result.get("status") != "SUCCESS":

        st.markdown(
            f"""
            <div style="
                background:#162238;
                border:1px solid #475569;
                border-radius:12px;
                padding:20px;
                color:#ffffff;
                font-size:18px;
                font-weight:600;
            ">
                {result.get("status", "REPORT UNAVAILABLE")}
            </div>
            """,
            unsafe_allow_html=True
        )
        return

    malicious = result["malicious"]
    suspicious = result["suspicious"]
    harmless = result["harmless"]
    undetected = result["undetected"]

    st.markdown("""
    <div style="
        background:#162238;
        border:1px solid #475569;
        border-radius:12px;
        padding:15px;
        margin-bottom:10px;
    ">
        <p style="
            color:#FFFFFF;
            font-size:20px;
            font-weight:700;
            margin:0;
        ">
            VirusTotal Security Report
        </p>
        <p style="
            color:#CBD5E1;
            font-size:14px;
            margin-top:6px;
        ">
            URL scan statistics from security vendors
        </p>
    </div>
    """, unsafe_allow_html=True)

    c1, c2, c3, c4 = st.columns(4)

    with c1:
        st.markdown(f"""
        <div style="
            background:#351818;
            border:1px solid #EF4444;
            border-radius:12px;
            padding:18px;
            text-align:center;
        ">
            <p style="color:#FCA5A5;font-size:16px;font-weight:700;">
                MALICIOUS
            </p>
            <p style="color:#FFFFFF;font-size:34px;font-weight:800;">
                {malicious}
            </p>
        </div>
        """, unsafe_allow_html=True)

    with c2:
        st.markdown(f"""
        <div style="
            background:#392718;
            border:1px solid #F59E0B;
            border-radius:12px;
            padding:18px;
            text-align:center;
        ">
            <p style="color:#FCD34D;font-size:16px;font-weight:700;">
                SUSPICIOUS
            </p>
            <p style="color:#FFFFFF;font-size:34px;font-weight:800;">
                {suspicious}
            </p>
        </div>
        """, unsafe_allow_html=True)

    with c3:
        st.markdown(f"""
        <div style="
            background:#163323;
            border:1px solid #22C55E;
            border-radius:12px;
            padding:18px;
            text-align:center;
        ">
            <p style="color:#86EFAC;font-size:16px;font-weight:700;">
                HARMLESS
            </p>
            <p style="color:#FFFFFF;font-size:34px;font-weight:800;">
                {harmless}
            </p>
        </div>
        """, unsafe_allow_html=True)

    with c4:
        st.markdown(f"""
        <div style="
            background:#1E293B;
            border:1px solid #94A3B8;
            border-radius:12px;
            padding:18px;
            text-align:center;
        ">
            <p style="color:#CBD5E1;font-size:16px;font-weight:700;">
                UNDETECTED
            </p>
            <p style="color:#FFFFFF;font-size:34px;font-weight:800;">
                {undetected}
            </p>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("""
    <p style="
        color:#CBD5E1;
        font-size:14px;
        margin-top:12px;
    ">
        Malicious = detected as harmful |
        Suspicious = potentially unsafe |
        Harmless = reported harmless |
        Undetected = no detection
    </p>
    """, unsafe_allow_html=True)

    if malicious > 0:
        st.error(
            "Warning: VirusTotal security vendors detected "
            "this URL as malicious."
        )

    elif suspicious > 0:
        st.warning(
            "Caution: Some vendors flagged this URL as suspicious."
        )

    else:
        st.success(
            "No malicious detections reported in this scan. "
            "This does not guarantee that the URL is safe."
        )

# =========================
# SIDEBAR
# =========================
st.sidebar.markdown("""
# 🛡️ SCAMGUARD AI

### Smart Scam Detection
""")

page = st.sidebar.radio(
    "Navigation",
    ["Scanner", "Dashboard", "History", "About"]
)

st.sidebar.markdown("---")
st.sidebar.caption("AI-powered Scam & Fraud Detection")

# =========================
# SCANNER
# =========================
if page == "Scanner":

    st.title("🛡️ SCAMGUARD AI")

    st.subheader(
        "AI Scam Message & Fraud Link Detector"
    )

    st.write(
        "Analyze suspicious SMS, messages and URLs "
        "to identify possible fraud."
    )

    message = st.text_area(
        "Paste your message or URL here",
        height=180,
        placeholder="Paste suspicious SMS, WhatsApp message or link..."
    )

    if st.button(
        "🔍 Analyze Message",
        use_container_width=True
    ):

        if not message.strip():

            st.warning("Please enter a message first.")

        else:

            with st.spinner("Analyzing message..."):

                prediction, score, level, words, urls = (
                    analyze_message(message)
                )

                vt_result = {"status": "NOT CHECKED"}

                if urls:
                    vt_result = virustotal_check(urls[0])

                vt_text = str(vt_result)

                save_analysis(
                    message,
                    prediction,
                    score,
                    level,
                    vt_text
                )

            st.markdown("---")
            st.subheader("Analysis Results")

            c1, c2, c3 = st.columns(3)

            c1.metric("Prediction", prediction)
            c2.metric("Risk Score", f"{score}%")
            c3.metric("Risk Level", level)

            if level == "HIGH RISK":
                st.error("⚠️ High-risk indicators detected!")

            elif level == "MEDIUM RISK":
                st.warning("⚠️ Suspicious indicators detected.")

            else:
                st.success("✅ No strong scam indicators detected.")

            st.progress(score / 100)

            st.markdown("### 🔎 Suspicious Keywords")

            if words:
                st.write(", ".join(words))
            else:
                st.write(
                    "No matching suspicious keywords detected."
                )

            st.markdown("### 🔗 Detected URLs")

            if urls:
                for url in urls:
                    st.code(url)
            else:
                st.write("No URLs detected.")

            st.markdown("### 🛡️ VirusTotal Report")

            if urls:
                display_vt_report(vt_result)
            else:
                st.info(
                    "No URL detected. VirusTotal URL scan was skipped."
                )

            st.markdown("### 💡 Safety Advice")

            if level == "HIGH RISK":

                st.write(
                    "Avoid clicking links, sharing OTPs, passwords "
                    "or making payments. Verify with official sources."
                )

            elif level == "MEDIUM RISK":

                st.write(
                    "Verify the sender and check the message "
                    "through official channels."
                )

            else:

                st.write(
                    "Always verify the sender. A low score does not "
                    "guarantee that the message is genuine."
                )

            st.caption(
                "SCAMGUARD AI is an educational prototype. "
                "It cannot guarantee the detection of every scam."
            )

# =========================
# DASHBOARD
# =========================
elif page == "Dashboard":

    st.title("📊 Dashboard")

    data = get_history()

    if not data:

        st.info("No analysis data available yet.")

    else:

        total = len(data)
        scams = sum(
            1 for row in data if row[3] == "SCAM"
        )
        suspicious = sum(
            1 for row in data if row[3] == "SUSPICIOUS"
        )
        safe = sum(
            1 for row in data if row[3] == "LIKELY SAFE"
        )

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Total Analyses", total)
        c2.metric("Scam", scams)
        c3.metric("Suspicious", suspicious)
        c4.metric("Likely Safe", safe)

        st.markdown("---")
        st.subheader("Analysis Distribution")

        chart_data = {
            "Category": ["Scam", "Suspicious", "Likely Safe"],
            "Count": [scams, suspicious, safe]
        }

        st.bar_chart(
            chart_data,
            x="Category",
            y="Count"
        )

        st.subheader("Recent Activity")

        for row in data[:5]:

            st.markdown(
                f"**{row[1]}** | {row[3]} | Risk: {row[4]}%"
            )

# =========================
# HISTORY
# =========================
elif page == "History":

    st.title("📜 Analysis History")

    data = get_history()

    if not data:

        st.info("History is empty.")

    else:

        search = st.text_input("🔎 Search history")

        filtered = [
            row for row in data
            if search.lower() in row[2].lower()
        ]

        for row in filtered:

            with st.expander(
                f"{row[1]} | {row[3]} | {row[4]}%"
            ):

                st.write("**Message:**")
                st.write(row[2])

                st.write("**Prediction:**", row[3])
                st.write("**Risk Score:**", f"{row[4]}%")
                st.write("**Risk Level:**", row[5])
                st.write("**VirusTotal:**", row[6])

        st.markdown("---")

        csv_buffer = io.StringIO()
        writer = csv.writer(csv_buffer)

        writer.writerow([
            "ID", "Timestamp", "Message",
            "Prediction", "Risk Score",
            "Risk Level", "VirusTotal"
        ])

        writer.writerows(filtered)

        st.download_button(
            "📥 Download History CSV",
            data=csv_buffer.getvalue(),
            file_name="scamguard_history.csv",
            mime="text/csv"
        )

# =========================
# ABOUT
# =========================
elif page == "About":

    st.title("ℹ️ About SCAMGUARD AI")

    st.markdown("""
    ## SCAMGUARD AI

    An AI-powered prototype designed to analyze suspicious
    messages and potential fraud links.

    ### Features

    - Machine Learning message classification
    - Risk score estimation
    - Suspicious keyword detection
    - URL pattern detection
    - VirusTotal URL analysis
    - Analysis history
    - Dashboard analytics
    - CSV report export

    ### Technologies

    - Python
    - Streamlit
    - Scikit-learn
    - TF-IDF
    - Logistic Regression
    - SQLite
    - VirusTotal API

    ### Disclaimer

    This application is an educational prototype.
    Predictions cannot guarantee safety or fraud.
    Verify suspicious messages independently.
    """)
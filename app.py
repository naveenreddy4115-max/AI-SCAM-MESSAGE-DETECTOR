
import streamlit as st
import requests
import sqlite3
import re
import csv
import io
import hashlib
import base64
from datetime import datetime
from urllib.parse import urlparse
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

# ---------------- CONFIG ----------------
st.set_page_config(
    page_title="SCAMGUARD AI",
    page_icon="🛡️",
    layout="wide"
)

# ---------------- STYLE ----------------
st.markdown("""
<style>
.stApp {
    background: #07111f;
    color: #ffffff;
}
[data-testid="stSidebar"] {
    background: #101b2d;
}
h1, h2, h3, h4, p, label, span, div {
    color: inherit;
}
.stMarkdown, .stMarkdown p, .stMarkdown li {
    color: #f1f5f9;
}
input, textarea {
    color: #ffffff !important;
}
div[data-testid="stMetric"] {
    background: #142238;
    border: 1px solid #334155;
    padding: 16px;
    border-radius: 12px;
}
div[data-testid="stMetricLabel"] {
    color: #cbd5e1 !important;
}
div[data-testid="stMetricValue"] {
    color: #ffffff !important;
}
.stTextArea textarea {
    background: #132238 !important;
    color: white !important;
    border: 1px solid #64748b !important;
}
.stTextInput input {
    background: #132238 !important;
    color: white !important;
}
.stButton button {
    background: #2563eb;
    color: white !important;
    border-radius: 10px;
    border: none;
    padding: 10px 20px;
}
.stButton button:hover {
    background: #1d4ed8;
    color: white !important;
}
.scam-card {
    background: #132238;
    border: 1px solid #334155;
    border-radius: 15px;
    padding: 20px;
    margin-bottom: 15px;
}
.vt-card {
    padding: 22px 15px;
    border-radius: 14px;
    text-align: center;
    margin: 5px;
    min-height: 125px;
}
.vt-card h2 {
    font-size: 36px;
    margin: 0;
    color: white !important;
}
.vt-card p {
    font-size: 17px;
    font-weight: bold;
    color: white !important;
}
.red-card {
    background: #7f1d1d;
    border: 2px solid #ef4444;
}
.orange-card {
    background: #7c2d12;
    border: 2px solid #fb923c;
}
.green-card {
    background: #14532d;
    border: 2px solid #4ade80;
}
.blue-card {
    background: #1e3a8a;
    border: 2px solid #60a5fa;
}
.gray-card {
    background: #334155;
    border: 2px solid #94a3b8;
}
.result-box {
    background: #132238;
    border: 1px solid #475569;
    padding: 20px;
    border-radius: 15px;
}
small, .stCaption {
    color: #cbd5e1 !important;
}
hr {
    border-color: #334155;
}
</style>
""", unsafe_allow_html=True)

# ---------------- DATABASE ----------------
DB = "scam_history.db"

def init_db():
    conn = sqlite3.connect(DB)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            input_text TEXT,
            result TEXT,
            risk_score INTEGER,
            input_type TEXT
        )
    """)
    conn.commit()
    conn.close()

def save_history(text, result, score, input_type):
    conn = sqlite3.connect(DB)
    conn.execute(
        "INSERT INTO history (timestamp,input_text,result,risk_score,input_type) VALUES (?,?,?,?,?)",
        (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
         text, result, score, input_type)
    )
    conn.commit()
    conn.close()

def load_history():
    conn = sqlite3.connect(DB)
    df = __import__("pandas").read_sql_query(
        "SELECT * FROM history ORDER BY id DESC", conn
    )
    conn.close()
    return df

init_db()

# ---------------- AI MODEL ----------------
training_texts = [
    "Congratulations you won a prize claim now",
    "You won lottery send bank details",
    "Urgent account blocked verify password",
    "Click here to claim free gift",
    "Send OTP to receive money",
    "Your account will be suspended immediately",
    "Pay processing fee to get reward",
    "Congratulations selected for cash prize",
    "Verify your bank account immediately",
    "Urgent payment required",
    "Free recharge claim your offer",
    "Send your card number and OTP",
    "Your parcel is held pay fee",
    "Investment guaranteed double your money",
    "Click suspicious link to update KYC",
    "Your debit card blocked call immediately",
    "Claim your bonus now",
    "You have won a free smartphone",
    "Job offer pay registration fee",
    "Share your UPI PIN to receive payment",
    "Hello how are you",
    "Good morning have a nice day",
    "Meeting scheduled for tomorrow",
    "Please send the assignment",
    "I will call you later",
    "Happy birthday have a wonderful day",
    "Your order has been delivered",
    "Thank you for your help",
    "Let us meet this evening",
    "The class starts at nine",
    "Please check the document",
    "Can you send me the notes",
    "I reached home safely",
    "Your appointment is confirmed",
    "We are planning a trip",
    "The weather is nice today",
    "I am going to college",
    "Please call me when free",
    "Lunch is ready",
    "See you tomorrow"
]

training_labels = [
    1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,
    0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0
]

model = Pipeline([
    ("tfidf", TfidfVectorizer(ngram_range=(1,2))),
    ("classifier", LogisticRegression(max_iter=1000))
])

model.fit(training_texts, training_labels)

# ---------------- DETECTION ----------------
scam_keywords = [
    "otp", "password", "verify", "blocked", "suspended",
    "urgent", "winner", "won", "prize", "lottery",
    "claim", "free gift", "cash prize", "bank details",
    "upi pin", "processing fee", "double your money",
    "click here", "immediately", "limited offer",
    "account blocked", "kyc", "refund", "payment required",
    "send otp", "card number", "investment guaranteed"
]

url_patterns = [
    r"http://",
    r"https://",
    r"bit\.ly",
    r"tinyurl",
    r"t\.co/",
    r"goo\.gl",
    r"@",
    r"\.xyz",
    r"\.top",
    r"\.click",
    r"\.buzz",
    r"\.tk",
    r"\.ml",
    r"\.ga",
    r"\.gq",
    r"\.cf"
]

def scan_text(text):
    text_lower = text.lower()

    probability = model.predict_proba([text])[0][1]
    score = int(probability * 100)

    keyword_matches = [
        word for word in scam_keywords
        if word in text_lower
    ]

    links = re.findall(
        r"https?://[^\s]+|www\.[^\s]+",
        text,
        flags=re.IGNORECASE
    )

    suspicious_patterns = [
        pattern for pattern in url_patterns
        if re.search(pattern, text_lower)
    ]

    if keyword_matches:
        score += min(len(keyword_matches) * 8, 30)

    if suspicious_patterns:
        score += min(len(suspicious_patterns) * 10, 20)

    if links:
        score += 10

    score = min(score, 100)

    if score >= 70:
        result = "HIGH RISK"
    elif score >= 40:
        result = "SUSPICIOUS"
    else:
        result = "LOW RISK"

    return score, result, keyword_matches, links

# ---------------- VIRUSTOTAL ----------------
def get_vt_key():
    try:
        return st.secrets["VIRUSTOTAL_API_KEY"]
    except Exception:
        return ""

def vt_check(url):
    key = get_vt_key()

    if not key:
        return {"error": "API KEY NOT CONFIGURED"}

    headers = {"x-apikey": key}

    try:
        url_id = base64.urlsafe_b64encode(
            url.encode()
        ).decode().strip("=")

        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=20
        )

        if response.status_code == 404:
            submit = requests.post(
                "https://www.virustotal.com/api/v3/urls",
                data={"url": url},
                headers=headers,
                timeout=20
            )

            if submit.status_code not in (200, 201):
                return {"error": "URL submission failed"}

            analysis_id = submit.json().get("data", {}).get("id")

            return {
                "pending": True,
                "analysis_id": analysis_id
            }

        if response.status_code != 200:
            return {"error": f"HTTP {response.status_code}"}

        stats = response.json().get("data", {}).get(
            "attributes", {}
        ).get("last_analysis_stats", {})

        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0)
        }

    except requests.exceptions.Timeout:
        return {"error": "Request timed out"}

    except requests.exceptions.ConnectionError:
        return {"error": "Connection error"}

    except Exception as e:
        return {"error": str(e)}

def vt_analysis(analysis_id):
    key = get_vt_key()
    if not key:
        return {"error": "API KEY NOT CONFIGURED"}

    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers={"x-apikey": key},
            timeout=20
        )

        if response.status_code != 200:
            return {"error": f"Analysis HTTP {response.status_code}"}

        data = response.json().get("data", {}).get("attributes", {})
        status = data.get("status")

        if status != "completed":
            return {"pending": True}

        stats = data.get("stats", {})

        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0)
        }

    except Exception:
        return {"error": "Unable to retrieve analysis"}

# ---------------- UI HEADER ----------------
st.markdown("""
<div style="text-align:center;padding:10px;">
<h1 style="color:#60a5fa;font-size:42px;">
🛡️ SCAMGUARD AI
</h1>
<p style="color:#cbd5e1;font-size:18px;">
AI-Powered Scam Message & Fraud Link Detector
</p>
</div>
""", unsafe_allow_html=True)

st.divider()

# ---------------- SIDEBAR ----------------
st.sidebar.markdown("# 🛡️ SCAMGUARD AI")
st.sidebar.caption("Smart Scam & Fraud Detection")

page = st.sidebar.radio(
    "Navigation",
    ["Scanner", "Dashboard", "History", "About"]
)

st.sidebar.divider()
st.sidebar.caption("Stay alert. Stay protected.")

# ---------------- SCANNER ----------------
if page == "Scanner":

    st.markdown("## 🔍 Scam Message & Link Scanner")

    st.write(
        "Analyze suspicious messages, URLs and possible fraud attempts."
    )

    text_input = st.text_area(
        "Paste your message or link here",
        placeholder="Example: Your bank account is blocked. Click https://fake-bank-login-example.com immediately...",
        height=180
    )

    if st.button("🚀 ANALYZE NOW", use_container_width=True):

        if not text_input.strip():
            st.warning("Please enter a message or URL.")
        else:

            score, result, matches, links = scan_text(text_input)

            save_history(
                text_input,
                result,
                score,
                "URL" if links else "Message"
            )

            st.session_state["last_scan"] = {
                "text": text_input,
                "score": score,
                "result": result,
                "matches": matches,
                "links": links
            }

    if "last_scan" in st.session_state:

        scan = st.session_state["last_scan"]

        st.divider()
        st.markdown("## 📊 Detection Result")

        col1, col2, col3 = st.columns(3)

        col1.metric("Risk Score", f"{scan['score']} / 100")
        col2.metric("Classification", scan["result"])
        col3.metric("Detected Keywords", len(scan["matches"]))

        if scan["result"] == "HIGH RISK":
            st.error("🚨 High risk indicators detected. Be careful!")
        elif scan["result"] == "SUSPICIOUS":
            st.warning("⚠️ This content appears suspicious.")
        else:
            st.success("✅ Low risk indicators detected.")

        st.markdown("### 🔑 Suspicious Keywords")

        if scan["matches"]:
            st.write(", ".join(scan["matches"]))
        else:
            st.write("No matching keywords detected.")

        st.markdown("### 🔗 Detected URLs")

        if scan["links"]:
            for link in scan["links"]:
                st.code(link)
        else:
            st.write("No URLs detected in this message.")

        # -------- VIRUSTOTAL --------
        st.divider()
        st.markdown("## 🛡️ VirusTotal Report")

        if scan["links"]:

            selected_url = scan["links"][0].strip().rstrip(".,;!?)")

            st.markdown(
                f"""
                <div class="scam-card">
                <p style="font-size:17px;color:#ffffff;">
                <b>Scanned URL:</b>
                </p>
                <p style="color:#93c5fd;word-wrap:break-word;">
                {selected_url}
                </p>
                </div>
                """,
                unsafe_allow_html=True
            )

            if st.button("🔎 Check VirusTotal", use_container_width=True):

                if not get_vt_key():
                    st.error("API KEY NOT CONFIGURED")
                else:
                    with st.spinner("Checking VirusTotal..."):
                        vt_data = vt_check(selected_url)

                    st.session_state["vt_result"] = vt_data
                    st.session_state["vt_url"] = selected_url

            if (
                "vt_result" in st.session_state
                and st.session_state.get("vt_url") == selected_url
            ):

                vt_data = st.session_state["vt_result"]

                if "error" in vt_data:
                    st.error(vt_data["error"])

                elif vt_data.get("pending"):

                    st.info("URL submitted. Analysis is processing.")

                    if vt_data.get("analysis_id"):

                        if st.button("🔄 Refresh VirusTotal Analysis"):
                            refreshed = vt_analysis(
                                vt_data["analysis_id"]
                            )
                            st.session_state["vt_result"] = refreshed
                            st.rerun()

                    else:
                        st.caption(
                            "Please check the URL again after a few moments."
                        )

                else:

                    malicious = vt_data.get("malicious", 0)
                    suspicious = vt_data.get("suspicious", 0)
                    harmless = vt_data.get("harmless", 0)
                    undetected = vt_data.get("undetected", 0)

                    st.markdown("### Security Detection Summary")

                    c1, c2, c3, c4 = st.columns(4)

                    with c1:
                        st.markdown(
                            f"""
                            <div class="vt-card red-card">
                            <h2>{malicious}</h2>
                            <p>🔴 Malicious</p>
                            </div>
                            """,
                            unsafe_allow_html=True
                        )

                    with c2:
                        st.markdown(
                            f"""
                            <div class="vt-card orange-card">
                            <h2>{suspicious}</h2>
                            <p>🟠 Suspicious</p>
                            </div>
                            """,
                            unsafe_allow_html=True
                        )

                    with c3:
                        st.markdown(
                            f"""
                            <div class="vt-card green-card">
                            <h2>{harmless}</h2>
                            <p>🟢 Harmless</p>
                            </div>
                            """,
                            unsafe_allow_html=True
                        )

                    with c4:
                        st.markdown(
                            f"""
                            <div class="vt-card blue-card">
                            <h2>{undetected}</h2>
                            <p>🔵 Undetected</p>
                            </div>
                            """,
                            unsafe_allow_html=True
                        )

                    st.markdown("### 📌 Report Interpretation")

                    if malicious > 0:
                        st.error(
                            f"{malicious} security engines flagged this URL as malicious."
                        )

                    elif suspicious > 0:
                        st.warning(
                            f"{suspicious} engines marked this URL suspicious."
                        )

                    elif harmless > 0:
                        st.success(
                            "No malicious detections reported in the returned results."
                        )

                    else:
                        st.info(
                            "No conclusive detection information available."
                        )

                    st.caption(
                        "VirusTotal results reflect participating security engines "
                        "and are not a guarantee of safety."
                    )

        else:
            st.info(
                "No URL detected. VirusTotal URL checking is available "
                "when a link is present."
            )

        # -------- SAFETY --------
        st.divider()

        st.markdown("""
        <div class="scam-card">
        <h3>💡 Safety Advice</h3>
        <p>
        Avoid clicking unknown links, sharing OTPs, passwords or making payments.
        Verify information through official sources.
        </p>
        <p>
        SCAMGUARD AI is an educational prototype.
        It cannot guarantee detection of every scam.
        </p>
        </div>
        """, unsafe_allow_html=True)

# ---------------- DASHBOARD ----------------
elif page == "Dashboard":

    st.markdown("## 📈 Overall Statistics")

    df = load_history()

    if df.empty:
        st.info("No scan records available yet.")
    else:

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Scans", len(df))
        col2.metric(
            "High Risk",
            int((df["result"] == "HIGH RISK").sum())
        )
        col3.metric(
            "Suspicious",
            int((df["result"] == "SUSPICIOUS").sum())
        )
        col4.metric(
            "Low Risk",
            int((df["result"] == "LOW RISK").sum())
        )

        st.markdown("### 📊 Risk Distribution")

        counts = df["result"].value_counts()

        st.bar_chart(counts)

        st.markdown("### 🕒 Recent Scans")

        st.dataframe(
            df.head(20),
            use_container_width=True,
            hide_index=True
        )

# ---------------- HISTORY ----------------
elif page == "History":

    st.markdown("## 📜 Scan History")

    df = load_history()

    if df.empty:
        st.info("History is empty.")
    else:

        search_term = st.text_input("🔎 Search history")

        if search_term:
            df = df[
                df["input_text"].str.contains(
                    search_term,
                    case=False,
                    na=False
                )
            ]

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

        csv_data = df.to_csv(index=False).encode("utf-8")

        st.download_button(
            "📥 Download History CSV",
            data=csv_data,
            file_name="scamguard_history.csv",
            mime="text/csv",
            use_container_width=True
        )

        if st.button("🗑️ Clear All History"):

            conn = sqlite3.connect(DB)
            conn.execute("DELETE FROM history")
            conn.commit()
            conn.close()

            st.success("History cleared.")
            st.rerun()

# ---------------- ABOUT ----------------
elif page == "About":

    st.markdown("## ℹ️ About SCAMGUARD AI")

    st.markdown("""
    <div class="scam-card">
    <h3>🛡️ SCAMGUARD AI</h3>

    <p>
    SCAMGUARD AI is a web-based scam message and fraud link detection
    prototype built using Python and Streamlit.
    </p>

    <h4>Features</h4>

    <ul>
    <li>AI-based message classification</li>
    <li>Suspicious keyword detection</li>
    <li>URL detection</li>
    <li>VirusTotal security report integration</li>
    <li>Risk score estimation</li>
    <li>Scan history</li>
    <li>Dashboard statistics</li>
    <li>CSV export</li>
    </ul>

    <h4>Technology Stack</h4>

    <p>
    Python, Streamlit, Scikit-learn, SQLite,
    Requests, VirusTotal API
    </p>

    <p>
    This project is an educational prototype.
    Predictions should not be treated as a guarantee of security.
    </p>
    </div>
    """, unsafe_allow_html=True)

st.sidebar.caption("SCAMGUARD AI | Security Awareness Prototype")

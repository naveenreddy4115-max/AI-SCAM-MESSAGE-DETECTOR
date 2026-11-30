import streamlit as st
import re
import os
import requests
from urllib.parse import urlparse
from datetime import datetime

# ==========================================================
# PAGE CONFIG
# ==========================================================

st.set_page_config(
    page_title="SecureScan AI",
    page_icon="🛡️",
    layout="wide"
)

# ==========================================================
# PROFESSIONAL DESIGN - DARK GREEN
# ==========================================================

st.markdown("""
<style>
.stApp {
    background: #07110b;
    color: #f4f7f4;
}

.block-container {
    max-width: 1400px;
    padding-top: 1.4rem;
    padding-bottom: 3rem;
}

html, body, [class*="css"] {
    font-family: Arial, sans-serif;
}

h1, h2, h3, h4, p, li, label {
    color: #f4f7f4 !important;
}

.hero {
    text-align: center;
    padding: 20px 8px;
}

.hero-title {
    font-size: 42px;
    font-weight: 900;
    line-height: 1.35;
    color: #ffffff;
}

.green {
    color: #45f28b;
}

.subtitle {
    font-size: 20px;
    line-height: 1.8;
    color: #d5e3d9;
}

.card {
    background: #10251a;
    border: 1px solid #24543a;
    border-radius: 16px;
    padding: 24px;
    margin-bottom: 15px;
}

.card-title {
    font-size: 23px;
    font-weight: 800;
    color: #45f28b;
    margin-bottom: 12px;
}

.card-text {
    font-size: 18px;
    line-height: 1.85;
    color: #e4eee7;
}

.safe-card {
    background: #102e1b;
    border: 2px solid #36d878;
    border-radius: 16px;
    padding: 24px;
}

.warning-card {
    background: #342b11;
    border: 2px solid #ffc84b;
    border-radius: 16px;
    padding: 24px;
}

.danger-card {
    background: #351616;
    border: 2px solid #ff5b5b;
    border-radius: 16px;
    padding: 24px;
}

div[data-testid="stTextArea"] textarea {
    background: #ffffff !important;
    color: #111111 !important;
    font-size: 19px !important;
    line-height: 1.7 !important;
    border: 2px solid #45f28b !important;
    border-radius: 12px !important;
}

div[data-testid="stTextArea"] textarea::placeholder {
    color: #555555 !important;
    opacity: 1 !important;
}

div[data-testid="stTextInput"] input {
    background: white !important;
    color: #111111 !important;
    font-size: 18px !important;
}

div.stButton > button {
    background: #45f28b;
    color: #07110b !important;
    font-size: 18px;
    font-weight: 800;
    border-radius: 12px;
    border: none;
    min-height: 48px;
}

div.stButton > button:hover {
    background: #70ffa9;
    border: 1px solid white;
}

div[data-testid="stDownloadButton"] button {
    background: #163c26;
    color: #ffffff !important;
    border: 1px solid #45f28b;
    font-size: 17px;
    border-radius: 12px;
    min-height: 48px;
}

[data-testid="stMetric"] {
    background: #10251a;
    padding: 14px;
    border: 1px solid #24543a;
    border-radius: 12px;
}

[data-testid="stMetricValue"] {
    color: #45f28b !important;
}

[data-testid="stMetricLabel"] {
    color: white !important;
}

hr {
    border-color: #24543a;
}

</style>
""", unsafe_allow_html=True)


# ==========================================================
# SESSION STATE
# ==========================================================

if "history" not in st.session_state:
    st.session_state.history = []

if "last_result" not in st.session_state:
    st.session_state.last_result = None

if "input_text" not in st.session_state:
    st.session_state.input_text = ""


# ==========================================================
# DETECTION KEYWORDS
# ==========================================================

scam_keywords = [
    "otp", "password", "urgent", "blocked", "suspended",
    "verify", "verification", "bank", "kyc", "click here",
    "claim", "winner", "won", "prize", "free", "cash",
    "lottery", "pin", "refund", "limited time", "send money",
    "gift", "account locked", "registration fee",
    "act now", "immediately", "credit card", "debit card",
    "investment guaranteed", "processing fee", "confirm details",
    "wallet", "unlock account", "reward", "selected"
]

url_keywords = [
    "verify", "login", "secure", "account", "update",
    "bank", "free", "gift", "claim", "bonus", "wallet",
    "password", "signin", "reward", "urgent", "confirm",
    "support", "payment", "crypto"
]


# ==========================================================
# URL EXTRACTION
# ==========================================================

def extract_urls(text):

    pattern = r'(?i)\b(?:https?://|www\.)[^\s<>"\'()]+'

    found = re.findall(pattern, text)

    cleaned = []

    for url in found:
        url = url.rstrip(".,!?;:")
        cleaned.append(url)

    return list(dict.fromkeys(cleaned))


# ==========================================================
# MESSAGE ANALYSIS
# ==========================================================

def inspect_message(text):

    text_lower = text.lower()

    detected = [
        word for word in scam_keywords
        if word in text_lower
    ]

    return detected


# ==========================================================
# URL ANALYSIS
# ==========================================================

def inspect_url(url):

    risk_points = 0
    reasons = []

    url_lower = url.lower()

    normalized = (
        url if url.startswith(("http://", "https://"))
        else "https://" + url
    )

    try:

        parsed = urlparse(normalized)
        hostname = parsed.netloc.lower()

        if "@" in url:
            risk_points += 2
            reasons.append("URL contains an @ symbol.")

        if len(url) > 100:
            risk_points += 1
            reasons.append("The URL is unusually long.")

        if re.search(r"\d+\.\d+\.\d+\.\d+", hostname):
            risk_points += 3
            reasons.append("URL uses an IP address instead of a domain.")

        if url_lower.count("-") >= 3:
            risk_points += 1
            reasons.append("The URL contains multiple hyphens.")

        if hostname.startswith("xn--") or ".xn--" in hostname:
            risk_points += 2
            reasons.append("The domain uses encoded characters.")

        if parsed.scheme == "http":
            risk_points += 1
            reasons.append("The URL does not use HTTPS.")

        if hostname.count(".") >= 4:
            risk_points += 1
            reasons.append("The domain has many subdomains.")

        for keyword in url_keywords:

            if keyword in url_lower:
                risk_points += 1
                reasons.append(
                    "Suspicious keyword: " + keyword
                )

    except Exception:

        risk_points += 2
        reasons.append("Unable to properly parse this URL.")

    if risk_points >= 4:
        status = "HIGH RISK"

    elif risk_points >= 2:
        status = "SUSPICIOUS"

    else:
        status = "LOW RISK"

    return status, risk_points, reasons


# ==========================================================
# VIRUSTOTAL
# ==========================================================

def virustotal_scan_url(url):

    api_key = None

    try:
        api_key = st.secrets.get("VT_API_KEY")
    except Exception:
        pass

    if not api_key:
        api_key = os.environ.get("VT_API_KEY")

    if not api_key:

        return {
            "status": "NOT CONFIGURED",
            "details": "VirusTotal API key is not configured."
        }

    headers = {
        "x-apikey": api_key
    }

    normalized_url = (
        url if url.startswith(("http://", "https://"))
        else "https://" + url
    )

    try:

        response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            data={"url": normalized_url},
            headers=headers,
            timeout=20
        )

        if response.status_code == 429:

            return {
                "status": "RATE LIMITED",
                "details": "VirusTotal request limit reached."
            }

        if response.status_code != 200:

            return {
                "status": "ERROR",
                "details": "VirusTotal returned status "
                           + str(response.status_code)
            }

        analysis_id = response.json()["data"]["id"]

        report_response = requests.get(
            "https://www.virustotal.com/api/v3/analyses/"
            + analysis_id,
            headers=headers,
            timeout=20
        )

        if report_response.status_code != 200:

            return {
                "status": "PENDING",
                "details": "Analysis is pending. Try again later."
            }

        data = report_response.json()["data"]["attributes"]
        stats = data.get("stats", {})

        return {
            "status": "SUCCESS",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "analysis_id": analysis_id
        }

    except requests.exceptions.Timeout:

        return {
            "status": "ERROR",
            "details": "VirusTotal request timed out."
        }

    except Exception as e:

        return {
            "status": "ERROR",
            "details": str(e)
        }


# ==========================================================
# COMPLETE SCAN FUNCTION
# ==========================================================

def run_scan(text):

    text_lower = text.lower()

    suspicious_words = inspect_message(text)
    urls = extract_urls(text)

    url_results = []

    total_url_points = 0

    for url in urls:

        status, points, reasons = inspect_url(url)

        total_url_points += points

        url_results.append({
            "url": url,
            "status": status,
            "points": points,
            "reasons": reasons
        })

    # Basic pattern scoring
    message_score = len(suspicious_words)

    if len(suspicious_words) >= 3:
        message_score += 2

    if "http://" in text_lower:
        message_score += 1

    combined_score = message_score + total_url_points

    if combined_score >= 5:

        overall = "SCAM / HIGH RISK"
        category = "danger-card"

        telugu = (
            "ఈ సందేశంలో మోసం చేసే అవకాశమున్న "
            "సంకేతాలు కనిపిస్తున్నాయి. OTP, పాస్‌వర్డ్ "
            "లేదా డబ్బును పంపవద్దు. లింక్‌లను "
            "జాగ్రత్తగా పరిశీలించండి."
        )

        english = (
            "This message contains multiple potential "
            "scam indicators. Avoid sharing OTPs, "
            "passwords or money."
        )

    elif combined_score >= 2:

        overall = "SUSPICIOUS"
        category = "warning-card"

        telugu = (
            "ఈ సందేశంలో అనుమానాస్పద అంశాలు ఉన్నాయి. "
            "నమ్మే ముందు అధికారిక వెబ్‌సైట్ ద్వారా "
            "ధృవీకరించండి."
        )

        english = (
            "This message contains suspicious indicators. "
            "Verify the information through an official source."
        )

    else:

        overall = "LIKELY SAFE"
        category = "safe-card"

        telugu = (
            "ఈ సందేశంలో మా ప్రాథమిక పరిశీలన ప్రకారం "
            "ఎక్కువ అనుమానాస్పద సంకేతాలు కనిపించలేదు. "
            "అయినా జాగ్రత్తగా ఉండండి."
        )

        english = (
            "No major suspicious indicators were detected "
            "by this basic analysis. This does not guarantee safety."
        )

    # Demonstration heuristic, not ML
    if combined_score >= 5:
        demo_prediction = "SCAM"

    elif combined_score >= 2:
        demo_prediction = "SUSPICIOUS"

    else:
        demo_prediction = "SAFE"

    # VirusTotal scan
    vt_results = []

    for url in urls:

        vt_results.append({
            "url": url,
            "report": virustotal_scan_url(url)
        })

    result = {
        "date": datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
        "message": text,
        "overall": overall,
        "category": category,
        "english": english,
        "telugu": telugu,
        "prediction": demo_prediction,
        "score": combined_score,
        "keywords": suspicious_words,
        "urls": url_results,
        "vt": vt_results
    }

    return result


# ==========================================================
# HEADER
# ==========================================================

st.markdown("""
<div style="display:flex;justify-content:space-between;
align-items:center;flex-wrap:wrap;gap:10px;">

<div style="font-size:30px;font-weight:900;color:white;">
🛡️ SecureScan <span style="color:#45f28b;">AI</span>
</div>

<div style="font-size:17px;color:#d5e3d9;">
Cybersecurity Awareness Tool
</div>

</div>
""", unsafe_allow_html=True)

st.markdown("---")


# ==========================================================
# HERO
# ==========================================================

st.markdown("""
<div class="hero">

<div class="hero-title">
AI Scam Message &<br>
<span class="green">Fraud Link Detector</span>
</div>

<div class="subtitle">
Check suspicious messages and links before you trust them.<br>
Understand online risks in English and Telugu.
</div>

</div>
""", unsafe_allow_html=True)

st.markdown("---")


# ==========================================================
# MAIN LAYOUT
# ==========================================================

left, right = st.columns([1, 2.8], gap="large")


# ==========================================================
# LEFT SIDEBAR AREA
# ==========================================================

with left:

    st.markdown("""
    <div class="card">
    <div class="card-title">📚 Quick Navigation</div>
    <div class="card-text">
    • Scan Message<br><br>
    • Scan History<br><br>
    • Statistics<br><br>
    • Features<br><br>
    • Safety Tips
    </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("""
    <div class="card">
    <div class="card-title">✨ Features</div>
    <div class="card-text">
    🛡️ Scam Detection<br><br>
    🔗 URL Risk Analysis<br><br>
    🧪 VirusTotal Report<br><br>
    🌐 Telugu & English<br><br>
    📥 Download Report<br><br>
    🗑️ History Management
    </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("""
    <div class="card">
    <div class="card-title">💡 Safety Tips</div>
    <div class="card-text">
    • Never share OTPs.<br><br>
    • Avoid unknown links.<br><br>
    • Verify bank messages.<br><br>
    • Don't pay unknown fees.<br><br>
    • Check official websites.
    </div>
    </div>
    """, unsafe_allow_html=True)


# ==========================================================
# RIGHT MAIN SCAN AREA
# ==========================================================

with right:

    st.markdown("""
    <h2 style="text-align:center;color:#45f28b !important;">
    🔍 Check Your Message or Link
    </h2>
    """, unsafe_allow_html=True)

    st.markdown("""
    <p style="text-align:center;font-size:18px;">
    Paste a message, SMS, WhatsApp text or website URL below.
    </p>
    """, unsafe_allow_html=True)

    user_text = st.text_area(
        "Enter Message or URL",
        key="input_text",
        height=190,
        max_chars=10000,
        placeholder=(
            "Example: Your bank account is blocked. "
            "Click this link to verify your KYC..."
        )
    )

    st.markdown("""
    <p style="font-size:16px;color:#d5e3d9;">
    Enter your text in the white box above.
    </p>
    """, unsafe_allow_html=True)

    scan_col, clear_col = st.columns(2)

    with scan_col:

        scan_button = st.button(
            "🛡️ SCAN NOW",
            use_container_width=True
        )

    with clear_col:

        clear_input = st.button(
            "🧹 CLEAR INPUT",
            use_container_width=True
        )

    if clear_input:

        st.session_state.input_text = ""
        st.session_state.last_result = None

        st.rerun()

    if scan_button:

        if not user_text.strip():

            st.warning("Please enter a message or URL.")

        else:

            with st.spinner("Analyzing your message..."):

                result = run_scan(user_text)

            st.session_state.last_result = result

            # Save to session history
            st.session_state.history.insert(0, result)

            st.success("Scan completed!")


# ==========================================================
# RESULTS
# ==========================================================

result = st.session_state.last_result

if result:

    st.markdown("---")

    st.markdown("""
    <h2 style="text-align:center;color:#45f28b !important;">
    📊 Scan Results
    </h2>
    """, unsafe_allow_html=True)

    st.markdown(
        f"""
        <div class="{result["category"]}">
        <h1 style="text-align:center;">
        {result["overall"]}
        </h1>
        <p style="text-align:center;font-size:19px;">
        Scan completed: {result["date"]}
        </p>
        </div>
        """,
        unsafe_allow_html=True
    )

    st.markdown("")

    st.markdown("""
    <div class="card">
    <div class="card-title">🇬🇧 English Explanation</div>
    <div class="card-text">
    """, unsafe_allow_html=True)

    st.write(result["english"])

    st.markdown("</div></div>", unsafe_allow_html=True)

    st.markdown("""
    <div class="card">
    <div class="card-title">🇮🇳 తెలుగు వివరణ</div>
    <div class="card-text">
    """, unsafe_allow_html=True)

    st.write(result["telugu"])

    st.markdown("</div></div>", unsafe_allow_html=True)

    # ======================================================
    # DEMONSTRATION PREDICTION
    # ======================================================

    st.markdown("---")

    st.markdown("""
    <h3 style="color:#45f28b !important;">
    🤖 Detection Analysis
    </h3>
    """, unsafe_allow_html=True)

    m1, m2 = st.columns(2)

    m1.metric(
        "Detection Label",
        result["prediction"]
    )

    m2.metric(
        "Risk Indicator Score",
        result["score"]
    )

    st.caption(
        "This is a rule-based demonstration score, "
        "not a calibrated probability or trained ML model."
    )

    # ======================================================
    # KEYWORDS
    # ======================================================

    st.markdown("---")

    st.markdown("""
    <h3 style="color:#45f28b !important;">
    ⚠️ Suspicious Keywords
    </h3>
    """, unsafe_allow_html=True)

    if result["keywords"]:

        st.write(", ".join(result["keywords"]))

    else:

        st.success("No suspicious keywords detected.")

    # ======================================================
    # URL REPORT
    # ======================================================

    st.markdown("---")

    st.markdown("""
    <h3 style="color:#45f28b !important;">
    🔗 URL Risk Analysis
    </h3>
    """, unsafe_allow_html=True)

    if result["urls"]:

        for item in result["urls"]:

            st.markdown("""
            <div class="card">
            """, unsafe_allow_html=True)

            st.markdown(
                "**URL:** " + item["url"]
            )

            st.markdown(
                "**Risk Status:** " + item["status"]
            )

            st.markdown(
                "**Risk Indicators:** " + str(item["points"])
            )

            if item["reasons"]:

                st.markdown("**Reasons:**")

                for reason in item["reasons"]:

                    st.write("• " + reason)

            else:

                st.write("No basic URL risk indicators detected.")

            st.markdown("</div>", unsafe_allow_html=True)

    else:

        st.info("No URL detected in the submitted message.")

    # ======================================================
    # VIRUSTOTAL REPORT
    # ======================================================

    st.markdown("---")

    st.markdown("""
    <h3 style="color:#45f28b !important;">
    🧪 VirusTotal Security Report
    </h3>
    """, unsafe_allow_html=True)

    if result["vt"]:

        for item in result["vt"]:

            st.markdown("**Scanned URL:**")

            st.code(item["url"])

            report = item["report"]

            if report["status"] == "SUCCESS":

                a, b, c, d = st.columns(4)

                a.metric("Malicious", report["malicious"])
                b.metric("Suspicious", report["suspicious"])
                c.metric("Harmless", report["harmless"])
                d.metric("Undetected", report["undetected"])

                vt_link = (
                    "https://www.virustotal.com/gui/url/"
                    + report["analysis_id"]
                )

                st.markdown(
                    f"[Open full VirusTotal report]({vt_link})"
                )

            else:

                st.warning(
                    report.get("details", report["status"])
                )

    else:

        st.info("No URL was found for VirusTotal analysis.")

    # ======================================================
    # COPY / DOWNLOAD REPORT
    # ======================================================

    st.markdown("---")

    st.markdown("""
    <h3 style="color:#45f28b !important;">
    📥 Save or Copy Your Report
    </h3>
    """, unsafe_allow_html=True)

    report_text = f"""
SECURESCAN AI - SCAN REPORT

Date: {result['date']}

Message:
{result['message']}

Overall Result:
{result['overall']}

Detection Label:
{result['prediction']}

Risk Indicator Score:
{result['score']}

English Explanation:
{result['english']}

Telugu Explanation:
{result['telugu']}

Suspicious Keywords:
{', '.join(result['keywords']) if result['keywords'] else 'None'}

URL Analysis:
"""

    for item in result["urls"]:

        report_text += f"""
URL: {item['url']}
Status: {item['status']}
Risk Indicators: {item['points']}
Reasons: {', '.join(item['reasons'])}
"""

    for item in result["vt"]:

        vt = item["report"]

        report_text += f"""

VirusTotal URL: {item['url']}
VirusTotal Status: {vt['status']}
"""

        if vt["status"] == "SUCCESS":

            report_text += f"""
Malicious: {vt['malicious']}
Suspicious: {vt['suspicious']}
Harmless: {vt['harmless']}
Undetected: {vt['undetected']}
"""

        else:

            report_text += vt.get("details", "") + "\n"

    report_text += """

DISCLAIMER:
This tool uses basic sample-based keyword and URL heuristics.
It does not guarantee that a message or URL is safe.
"""

    st.text_area(
        "Report text - select and copy",
        report_text,
        height=250
    )

    st.download_button(
        label="📥 DOWNLOAD REPORT (.TXT)",
        data=report_text,
        file_name="SecureScan_Report.txt",
        mime="text/plain",
        use_container_width=True
    )


# ==========================================================
# HISTORY
# ==========================================================

st.markdown("---")

st.markdown("""
<h2 style="color:#45f28b !important;">
🕘 Scan History
</h2>
""", unsafe_allow_html=True)

history = st.session_state.history

if history:

    st.write(
        f"Total saved scans: **{len(history)}**"
    )

    if st.button("🗑️ CLEAR ALL HISTORY"):

        st.session_state.history = []
        st.session_state.last_result = None

        st.rerun()

    for i, item in enumerate(history):

        with st.expander(
            f"{item['date']} | {item['overall']}"
        ):

            st.markdown("**Message:**")

            st.write(item["message"])

            st.markdown("**Result:**")

            st.write(item["overall"])

            st.markdown("**Detection Label:**")

            st.write(item["prediction"])

            delete_col, view_col = st.columns(2)

            with delete_col:

                if st.button(
                    "🗑️ DELETE",
                    key=f"delete_{i}"
                ):

                    st.session_state.history.pop(i)

                    st.rerun()

            with view_col:

                if st.button(
                    "📋 VIEW RESULT",
                    key=f"view_{i}"
                ):

                    st.session_state.last_result = item

                    st.rerun()

else:

    st.info("Your scan history will appear here after scanning.")


# ==========================================================
# STATISTICS
# ==========================================================

st.markdown("---")

st.markdown("""
<h2 style="color:#45f28b !important;">
📈 Scan Statistics
</h2>
""", unsafe_allow_html=True)

history = st.session_state.history

total_scans = len(history)

scam_count = sum(
    1 for x in history
    if x["overall"] == "SCAM / HIGH RISK"
)

suspicious_count = sum(
    1 for x in history
    if x["overall"] == "SUSPICIOUS"
)

safe_count = sum(
    1 for x in history
    if x["overall"] == "LIKELY SAFE"
)

s1, s2, s3, s4 = st.columns(4)

s1.metric("Total Scans", total_scans)
s2.metric("High Risk", scam_count)
s3.metric("Suspicious", suspicious_count)
s4.metric("Likely Safe", safe_count)


# ==========================================================
# FEATURES
# ==========================================================

st.markdown("---")

st.markdown("""
<h2 style="text-align:center;color:#45f28b !important;">
🚀 Website Features
</h2>
""", unsafe_allow_html=True)

f1, f2, f3 = st.columns(3)

with f1:

    st.markdown("""
    <div class="card">
    <div class="card-title">🛡️ Scam Detection</div>
    <div class="card-text">
    Identify suspicious words and common scam patterns.
    </div>
    </div>
    """, unsafe_allow_html=True)

with f2:

    st.markdown("""
    <div class="card">
    <div class="card-title">🔗 URL Analysis</div>
    <div class="card-text">
    Inspect URLs for common risk indicators.
    </div>
    </div>
    """, unsafe_allow_html=True)

with f3:

    st.markdown("""
    <div class="card">
    <div class="card-title">🧪 VirusTotal</div>
    <div class="card-text">
    Submit links for a multi-engine security report.
    </div>
    </div>
    """, unsafe_allow_html=True)

f4, f5, f6 = st.columns(3)

with f4:

    st.markdown("""
    <div class="card">
    <div class="card-title">🌐 Telugu & English</div>
    <div class="card-text">
    Understand the basic result in both languages.
    </div>
    </div>
    """, unsafe_allow_html=True)

with f5:

    st.markdown("""
    <div class="card">
    <div class="card-title">📥 Report Download</div>
    <div class="card-text">
    Download the current scan report as a text file.
    </div>
    </div>
    """, unsafe_allow_html=True)

with f6:

    st.markdown("""
    <div class="card">
    <div class="card-title">🕘 History</div>
    <div class="card-text">
    Review, view or delete previous scans.
    </div>
    </div>
    """, unsafe_allow_html=True)


# ==========================================================
# HOW IT WORKS
# ==========================================================

st.markdown("---")

st.markdown("""
<h2 style="text-align:center;color:#45f28b !important;">
⚙️ How It Works
</h2>
""", unsafe_allow_html=True)

st.markdown("""
<div class="card">

<div class="card-text">

<b>Step 1:</b> Paste a message or URL.<br><br>

<b>Step 2:</b> Click Scan Now.<br><br>

<b>Step 3:</b> Our basic checks inspect suspicious
words and link patterns.<br><br>

<b>Step 4:</b> Read the result and Telugu explanation.<br><br>

<b>Step 5:</b> If a URL is present and VirusTotal is configured,
review its report.<br><br>

<b>Step 6:</b> Download or copy the report and
review scan history.

</div>

</div>
""", unsafe_allow_html=True)


# ==========================================================
# DISCLAIMER
# ==========================================================

st.markdown("---")

st.markdown("""
<div class="card">
<div class="card-title">⚠️ Security Disclaimer</div>
<div class="card-text">

This tool uses basic keyword matching and URL risk indicators.
It is not a production-grade security scanner and may produce
false positives or false negatives.

A "Likely Safe" result does not guarantee that a message
or link is genuine.

Always verify important information through official sources.
Never share OTPs, passwords or sensitive bank information.

</div>
</div>
""", unsafe_allow_html=True)


# ==========================================================
# FOOTER
# ==========================================================

st.markdown("---")

st.markdown("""
<div style="text-align:center;padding:25px;">

<p style="font-size:28px;font-weight:900;color:#45f28b !important;">
🛡️ SecureScan AI
</p>

<p style="font-size:19px;color:#d5e3d9 !important;">
Detect Scams. Check Links. Stay Safe.
</p>

<p style="font-size:16px;color:#aab8af !important;">
Cybersecurity Awareness Project
</p>

</div>
""", unsafe_allow_html=True)

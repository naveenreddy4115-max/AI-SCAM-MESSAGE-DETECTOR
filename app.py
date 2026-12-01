import streamlit as st
import sqlite3, re, os, csv, io, json, requests
from datetime import datetime
from urllib.parse import urlparse

DB = 'scam_history.db'
VT_KEY = st.secrets.get('VIRUSTOTAL_API_KEY', '') if hasattr(st, 'secrets') else ''

st.set_page_config(page_title='ScamShield AI', page_icon='🛡️', layout='wide')

# --- High contrast, readable Glass UI ---
st.markdown('''<style>
.stApp {background: radial-gradient(circle at 15% 10%, #182b50 0%, #0b1224 40%, #070b16 100%); color:#f8fafc;}
[data-testid="stSidebar"] {background:linear-gradient(180deg,#101a32,#080d19); border-right:1px solid #344563;}
[data-testid="stSidebar"] * {color:#f1f5f9 !important;}
.block-container {padding-top:1.5rem; max-width:1450px;}
.panel {background:rgba(23,35,60,.86);border:1px solid rgba(140,170,220,.3);border-radius:18px;padding:20px;margin-bottom:12px;box-shadow:0 8px 30px rgba(0,0,0,.18);}
.hero {padding:20px 8px 10px;}
.hero h1 {color:#fff!important;font-size:2.6rem!important;}
.hero p {color:#cbd5e1!important;font-size:1.05rem;}
.stMarkdown, p, li, label, h1,h2,h3,h4 {color:#f8fafc;}
.stTextArea textarea, .stTextInput input {background:#fff!important;color:#111827!important;border:2px solid #cbd5e1!important;border-radius:12px!important;}
.stTextArea textarea::placeholder, .stTextInput input::placeholder {color:#64748b!important;}
.stButton button, .stDownloadButton button {border-radius:12px;border:1px solid #6b8dff;background:linear-gradient(90deg,#2563eb,#7c3aed);color:white!important;font-weight:700;}
.stButton button:hover,.stDownloadButton button:hover {border-color:#fff; color:#fff!important;}
.metric-card {background:#17243d;border:1px solid #405575;border-radius:14px;padding:18px;}
.small-muted {color:#cbd5e1!important;}
[data-testid="stMetricValue"] {color:#fff!important;}
[data-testid="stMetricLabel"] {color:#dbeafe!important;}
hr {border-color:#42516c;}
</style>''', unsafe_allow_html=True)

# --- Database and migration ---
def init_db():
    con=sqlite3.connect(DB)
    cur=con.cursor()
    cur.execute('CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, message TEXT, result TEXT, risk_score INTEGER, risk_level TEXT, kind TEXT)')
    cur.execute('PRAGMA table_info(history)')
    cols={r[1] for r in cur.fetchall()}
    for name, typ in [('timestamp','TEXT'),('message','TEXT'),('result','TEXT'),('risk_score','INTEGER'),('risk_level','TEXT'),('kind','TEXT')]:
        if name not in cols:
            cur.execute(f'ALTER TABLE history ADD COLUMN {name} {typ}')
    con.commit()
    con.close()

def save_record(text, result, score, level, kind):
    con=sqlite3.connect(DB)
    con.execute('INSERT INTO history(timestamp,message,result,risk_score,risk_level,kind) VALUES(?,?,?,?,?,?)',
    (datetime.now().strftime('%Y-%m-%d %H:%M:%S'),text,result,int(score),level,kind))
    con.commit()
    con.close()

def get_history():
    con=sqlite3.connect(DB)
    con.row_factory=sqlite3.Row
    rows=con.execute('SELECT * FROM history ORDER BY id DESC').fetchall()
    con.close()
    return [dict(r) for r in rows]

def clear_history():
    con=sqlite3.connect(DB)
    con.execute('DELETE FROM history')
    con.commit()
    con.close()

init_db()

# --- Analysis rules ---
SCAM_TERMS = {
 'urgent':3,'verify':2,'verification':2,'otp':4,'password':3,
 'blocked':3,'suspended':3,'account':1,'bank':2,'kyc':3,
 'prize':3,'winner':3,'won':2,'claim':2,'click here':3,
 'limited time':2,'gift':2,'refund':2,'payment':2,
 'transfer':3,'crypto':2,'investment':2,'loan':2,'fee':2,
 'parcel':2,'delivery':1,'police':3,'arrest':3,'tax':2,
 'support':1,'wallet':2,'confirm':1
}

def scan_message(text):
    lower=text.lower()
    score=0
    reasons=[]
    for term,weight in SCAM_TERMS.items():
        if term in lower:
            score+=weight
            reasons.append(f'Keyword/phrase: {term}')

    urls=re.findall(r'https?://\S+|www\.\S+',text,flags=re.I)
    if urls:
        score+=2
        reasons.append('Contains link(s) — inspect carefully')
        for u in urls:
            host=urlparse(u if u.startswith('http') else 'http://'+u).hostname or ''
            if any(x in host.lower() for x in ['bit.ly','tinyurl','t.co','goo.gl','is.gd','cutt.ly']):
                score+=3
                reasons.append(f'Shortened URL: {host}')
            if re.search(r'\d{1,3}(\.\d{1,3}){3}',host):
                score+=3
                reasons.append('URL uses an IP address')
            if host.count('-')>=2:
                score+=1
                reasons.append('URL domain has multiple hyphens')

    if re.search(r'\b\d{6}\b',text):
        score+=1
        reasons.append('Contains a six-digit code')

    score=min(100,score*7)

    if score>=55:
        level='HIGH RISK'
        result='Likely suspicious — do not click links or share personal details.'
    elif score>=25:
        level='MEDIUM RISK'
        result='Some suspicious indicators found. Verify independently.'
    else:
        level='LOW RISK'
        result='Few suspicious indicators found. Still verify the sender.'

    return score,level,result,reasons,urls

def scan_url(url):
    text=url.strip()
    if not text:
        return 0,'LOW RISK','Please enter a URL.',[],[]

    if not text.startswith(('http://','https://')):
        text='https://'+text

    host=urlparse(text).hostname or ''
    score=0
    reasons=[]

    if not host:
        score+=30
        reasons.append('URL could not be parsed')
    if not text.startswith('https://'):
        score+=10
        reasons.append('No HTTPS scheme detected')
    if any(x in host.lower() for x in ['bit.ly','tinyurl','t.co','goo.gl','is.gd','cutt.ly']):
        score+=30
        reasons.append('Shortened link hides destination')
    if re.search(r'\d{1,3}(\.\d{1,3}){3}',host):
        score+=30
        reasons.append('Domain appears to use an IP address')
    if host.count('-')>=2:
        score+=10
        reasons.append('Domain contains multiple hyphens')
    if any(word in text.lower() for word in ['login','verify','secure','bank','wallet','update','password']):
        score+=15
        reasons.append('URL includes common credential/payment wording')

    score=min(100,score)

    if score>=55:
        level='HIGH RISK'
        result='URL has multiple suspicious indicators. Avoid opening it.'
    elif score>=25:
        level='MEDIUM RISK'
        result='URL needs careful verification.'
    else:
        level='LOW RISK'
        result='Few URL indicators found; this does not prove it is safe.'

    return score,level,result,reasons,[text]

# --- VirusTotal ---
def vt_check(url):
    if not VT_KEY:
        return 'VirusTotal API key is not configured in Streamlit secrets.'

    try:
        normalized=url if url.startswith(('http://','https://')) else 'https://'+url

        resp=requests.post(
            'https://www.virustotal.com/api/v3/urls',
            data={'url':normalized},
            headers={'x-apikey':VT_KEY},
            timeout=20
        )

        if resp.status_code not in (200,201):
            return f'VirusTotal request failed ({resp.status_code}).'

        aid=resp.json().get('data',{}).get('id')
        if not aid:
            return 'VirusTotal did not return an analysis ID.'

        result=requests.get(
            f'https://www.virustotal.com/api/v3/analyses/{aid}',
            headers={'x-apikey':VT_KEY},
            timeout=20
        )

        if result.status_code!=200:
            return 'Analysis submitted; report could not be retrieved yet.'

        stats=result.json().get('data',{}).get('attributes',{}).get('stats',{})
        return 'VirusTotal results: '+', '.join(f'{k}: {v}' for k,v in stats.items())

    except Exception as e:
        return f'VirusTotal error: {e}'

# --- Sidebar ---
st.sidebar.markdown("## 🛡️ ScamShield AI")
st.sidebar.caption("Message & Link Safety Screening")

page=st.sidebar.radio(
    'NAVIGATION',
    ['Dashboard','Message Scanner','Link Checker','Statistics','Scan History','Reports','About']
)

st.sidebar.markdown("---")
st.sidebar.markdown("**FEATURES**")

for feat in [
    '📝 Message analysis',
    '🔗 URL indicators',
    '📊 Risk scoring',
    '🗂️ Scan history',
    '📥 CSV report',
    '🧪 VirusTotal (optional)'
]:
    st.sidebar.markdown(feat)

st.sidebar.markdown("---")
st.sidebar.caption("Screening indicators only — not a guarantee.")

# --- Main heading ---
st.markdown(
    '<div class="hero"><h1>🛡️ ScamShield AI</h1>'
    '<p>Detect suspicious messages and links • Scam / Fraud screening • English + Telugu</p></div>',
    unsafe_allow_html=True
)

# Clear callbacks
def clear_scanner():
    st.session_state.scanner_text=''

def clear_link():
    st.session_state.link_text=''

# --- Dashboard ---
if page=='Dashboard':

    records=get_history()
    total=len(records)
    high=sum(1 for r in records if (r.get('risk_level') or '').startswith('HIGH'))

    st.markdown(
        '<div class="panel"><h2>Dashboard Overview</h2>'
        '<p class="small-muted">Review activity and jump to a scanner.</p></div>',
        unsafe_allow_html=True
    )

    a,b,c=st.columns(3)
    a.metric('Total scans',total)
    b.metric('High risk scans',high)
    c.metric('Saved records',total)

    st.markdown("### Quick Actions")

    x,y=st.columns(2)

    with x:
        if st.button('📝 Scan a Message',use_container_width=True):
            st.session_state.nav_jump='Message Scanner'

    with y:
        if st.button('🔗 Check a Link',use_container_width=True):
            st.session_state.nav_jump='Link Checker'

    if records:
        st.markdown("### Recent Scans")
        for r in records[:5]:
            st.markdown(
                f"**{r.get('timestamp','')}** · {r.get('kind','')} · "
                f"{r.get('risk_level','')} · Score: {r.get('risk_score',0)}"
            )

    st.info(
        'Screening tool only: results are heuristic and cannot guarantee '
        'a message or website is safe or fraudulent.'
    )

# --- Message Scanner ---
elif page=='Message Scanner':

    st.markdown(
        '<div class="panel"><h2>📝 Message Scanner</h2>'
        '<p>Paste a text message, SMS, email snippet, or chat message below.</p></div>',
        unsafe_allow_html=True
    )

    st.text_area(
        'Message to analyze',
        key='scanner_text',
        height=190,
        placeholder='Paste suspicious message here...'
    )

    col1,col2=st.columns(2)

    with col1:
        scan=st.button('🔍 Scan Message',use_container_width=True)

    with col2:
        st.button('🧹 Clear Input',on_click=clear_scanner,use_container_width=True)

    if scan:

        msg=st.session_state.scanner_text.strip()

        if not msg:
            st.warning('Please paste a message first.')
        else:

            score,level,result,reasons,urls=scan_message(msg)
            save_record(msg,result,score,level,'Message')

            st.markdown("### Scan Result")
            st.metric('Risk Score',f'{score}/100')
            st.markdown(f"## {level}")
            st.write(result)

            if score>=55:
                st.error('తెలుగు: ఈ సందేశంలో అనుమానాస్పద లక్షణాలు ఉన్నాయి. లింక్ క్లిక్ చేయకండి; OTP/పాస్‌వర్డ్ ఇవ్వకండి.')
            elif score>=25:
                st.warning('తెలుగు: జాగ్రత్తగా పరిశీలించండి. పంపిన వ్యక్తిని వేరే మార్గంలో ధృవీకరించండి.')
            else:
                st.success('తెలుగు: తక్కువ అనుమాన సూచనలు కనిపించాయి. అయినా sender ని ధృవీకరించండి.')

            if reasons:
                st.markdown("### Indicators")
                for reason in reasons:
                    st.markdown(f'- {reason}')
            else:
                st.write('No keyword indicators detected by this simple rule set.')

            if urls:
                st.markdown("### Links found in message")
                for u in urls:
                    st.code(u)

                if VT_KEY:
                    with st.expander('VirusTotal check (optional)'):
                        st.write(vt_check(urls[0]))

            st.caption('Score is heuristic, not a calibrated probability or ML prediction.')

# --- Link Checker ---
elif page=='Link Checker':

    st.markdown(
        '<div class="panel"><h2>🔗 Link Checker</h2>'
        '<p>Review URL characteristics. Do not visit unknown links to test them.</p></div>',
        unsafe_allow_html=True
    )

    st.text_input(
        'URL to check',
        key='link_text',
        placeholder='https://example.com'
    )

    c1,c2=st.columns(2)

    with c1:
        check=st.button('🔍 Check URL',use_container_width=True)

    with c2:
        st.button('🧹 Clear URL',on_click=clear_link,use_container_width=True)

    if check:

        url=st.session_state.link_text.strip()

        if not url:
            st.warning('Please enter a URL.')
        else:

            score,level,result,reasons,urls=scan_url(url)
            save_record(url,result,score,level,'Link')

            st.metric('Risk Score',f'{score}/100')
            st.markdown(f"## {level}")
            st.write(result)

            if score>=55:
                st.error('తెలుగు: ఈ లింక్ అనుమానాస్పదంగా ఉంది. ఓపెన్ చేయవద్దు.')
            elif score>=25:
                st.warning('తెలుగు: ఈ లింక్‌ను జాగ్రత్తగా పరిశీలించండి.')
            else:
                st.info('తెలుగు: తక్కువ అనుమాన సూచనలు ఉన్నాయి. ఇది safe అని నిర్ధారణ కాదు.')

            for r in reasons:
                st.markdown(f'- {r}')

            if VT_KEY:
                with st.expander('VirusTotal report'):
                    st.write(vt_check(url))

            st.caption('This is heuristic URL screening, not a definitive verdict.')

# --- Statistics ---
elif page=='Statistics':

    records=get_history()
    st.markdown("## 📊 Statistics")

    total=len(records)
    high=sum(1 for r in records if 'HIGH' in (r.get('risk_level') or ''))
    medium=sum(1 for r in records if 'MEDIUM' in (r.get('risk_level') or ''))
    low=sum(1 for r in records if 'LOW' in (r.get('risk_level') or ''))

    a,b,c,d=st.columns(4)
    a.metric('Total',total)
    b.metric('High',high)
    c.metric('Medium',medium)
    d.metric('Low',low)

    if records:
        st.bar_chart({'Count':[high,medium,low]})
    else:
        st.info('No scan history yet. Scan messages or links to build statistics.')

# --- Scan History ---
elif page=='Scan History':

    st.markdown("## 🗂️ Scan History")
    records=get_history()

    query=st.text_input('Search history',placeholder='Search message, result, type...')

    filtered=[
        r for r in records
        if query.lower() in str(r.get('message','')).lower()
        or query.lower() in str(r.get('result','')).lower()
        or query.lower() in str(r.get('kind','')).lower()
    ]

    st.caption(f'{len(filtered)} record(s)')

    for r in filtered:

        with st.expander(
            f"#{r.get('id')} · {r.get('timestamp','')} · "
            f"{r.get('kind','')} · {r.get('risk_level','')} · Score {r.get('risk_score',0)}"
        ):

            st.write(r.get('message',''))
            st.write(r.get('result',''))

            if st.button('Delete this record',key=f"del_{r.get('id')}"):
                con=sqlite3.connect(DB)
                con.execute('DELETE FROM history WHERE id=?',(r.get('id'),))
                con.commit()
                con.close()
                st.rerun()

    if records and st.button('🗑️ Delete All History'):
        clear_history()
        st.success('History cleared.')
        st.rerun()

# --- Reports ---
elif page=='Reports':

    st.markdown("## 📥 Reports")
    records=get_history()

    if records:

        out=io.StringIO()
        writer=csv.DictWriter(
            out,
            fieldnames=['id','timestamp','kind','message','result','risk_score','risk_level']
        )
        writer.writeheader()

        for r in records:
            writer.writerow({k:r.get(k,'') for k in writer.fieldnames})

        st.download_button(
            '⬇️ Download scan history CSV',
            out.getvalue(),
            file_name='scamshield_scan_report.csv',
            mime='text/csv'
        )

        st.dataframe(records,use_container_width=True)

    else:
        st.info('No records available to export yet.')

# --- About ---
elif page=='About':

    st.markdown("## ℹ️ About ScamShield AI")

    st.markdown(
        '''<div class="panel"><h3>Project overview</h3>
        <p>ScamShield screens message text and URLs for common scam indicators using transparent heuristic rules.</p>
        <p><b>Features:</b> Message analysis, URL indicator review, risk score,
        bilingual guidance, scan history, CSV report export, optional VirusTotal check.</p></div>''',
        unsafe_allow_html=True
    )

    st.warning(
        'This app is an educational screening tool. It does not use a trained '
        'deep-learning model and cannot guarantee accurate classification. '
        'Never share OTPs, passwords, or banking details.'
    )

# --- Footer ---
st.markdown("---")
st.markdown(
    '<p style="text-align:center;color:#cbd5e1">'
    'ScamShield AI · Awareness and screening tool · Verify before you trust</p>',
    unsafe_allow_html=True
)


from pathlib import Path

import streamlit as st

# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="CloudSentinel | Cloud Security Operations",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

BASE_DIR = Path(__file__).parent
CSS_FILE = BASE_DIR / "assets" / "style.css"

# --------------------------------------------------
# GLOBAL THEME
# --------------------------------------------------

def load_css():
    if CSS_FILE.exists():
        st.markdown(
            f"<style>{CSS_FILE.read_text(encoding='utf-8')}</style>",
            unsafe_allow_html=True
        )

load_css()

# --------------------------------------------------
# SHARED SESSION STATE
# --------------------------------------------------

if "scan_results" not in st.session_state:
    st.session_state.scan_results = None

if "aws_connected" not in st.session_state:
    st.session_state.aws_connected = False

if "selected_region" not in st.session_state:
    st.session_state.selected_region = "ap-south-1"

# --------------------------------------------------
# SIDEBAR BRANDING
# --------------------------------------------------

with st.sidebar:
    st.markdown(
        """
        <div class="brand">
            <div class="brand-icon">🛡️</div>
            <div>
                <div class="brand-name">CLOUDSENTINEL</div>
                <div class="brand-subtitle">SECURITY OPERATIONS</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )

    st.divider()

    st.caption("PLATFORM")

    st.markdown(
        """
        <div class="sidebar-note">
            Monitor your cloud infrastructure.<br>
            Detect security risks.<br>
            Investigate findings.
        </div>
        """,
        unsafe_allow_html=True
    )

    st.divider()

    st.caption("CONNECTION")

    st.markdown(
        """
        <div class="connection-status">
            <span class="status-dot"></span>
            AWS connection is checked during scanning
        </div>
        """,
        unsafe_allow_html=True
    )

    st.divider()

    st.caption("ENVIRONMENT")
    st.code(st.session_state.selected_region)

    st.markdown(
        """
        <div class="sidebar-footer">
            CLOUDSENTINEL<br>
            <span>Secure. Monitor. Detect. Respond.</span>
        </div>
        """,
        unsafe_allow_html=True
    )

# --------------------------------------------------
# MULTIPAGE NAVIGATION
# --------------------------------------------------

dashboard = st.Page(
    "pages/1_Dashboard.py",
    title="Command Center",
    icon=":material/dashboard:",
    default=True
)

scan_center = st.Page(
    "pages/2_Scan_Center.py",
    title="Scan Center",
    icon=":material/radar:"
)

asset_inventory = st.Page(
    "pages/3_Asset_Inventory.py",
    title="Asset Inventory",
    icon=":material/cloud:"
)

security_posture = st.Page(
    "pages/4_Security_Posture.py",
    title="Security Posture",
    icon=":material/shield:"
)

findings = st.Page(
    "pages/5_Findings.py",
    title="Findings & Threats",
    icon=":material/warning:"
)

threat_intelligence = st.Page(
    "pages/6_Threat_Intelligence.py",
    title="Threat Intelligence",
    icon=":material/psychology:"
)

reports = st.Page(
    "pages/7_Reports.py",
    title="Reports",
    icon=":material/description:"
)

settings = st.Page(
    "pages/8_Settings.py",
    title="Settings",
    icon=":material/settings:"
)

about = st.Page(
    "pages/9_About.py",
    title="About",
    icon=":material/info:"
)

navigation = st.navigation(
    {
        "OPERATIONS": [
            dashboard,
            scan_center,
            asset_inventory
        ],
        "SECURITY": [
            security_posture,
            findings,
            threat_intelligence
        ],
        "MANAGEMENT": [
            reports,
            settings,
            about
        ]
    },
    position="sidebar"
)

navigation.run()

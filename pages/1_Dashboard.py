
import streamlit as st
from datetime import datetime

# --------------------------------------------------
# HEADER
# --------------------------------------------------

st.markdown(
    """
    <div style="display:flex; justify-content:space-between;
                align-items:center;">
        <div>
            <p style="color:#14b8a6; font-size:11px;
                      letter-spacing:2px; font-weight:700;">
                SECURITY OPERATIONS CENTER
            </p>
            <h1 style="margin:0;">Command Center</h1>
            <p style="color:#8296ad;">
                Your cloud security overview and monitoring workspace.
            </p>
        </div>
    </div>
    """,
    unsafe_allow_html=True
)

st.caption(
    f"Dashboard session: {datetime.now().strftime('%d %B %Y, %I:%M %p')}"
)

st.divider()

# --------------------------------------------------
# STATUS
# --------------------------------------------------

st.subheader("Infrastructure Overview")

aws_connected = st.session_state.get("aws_connected", False)

if aws_connected:
    st.success("AWS session verified.")
else:
    st.warning(
        "AWS connection has not been verified in this session. "
        "Visit Scan Center to initiate a scan."
    )

# --------------------------------------------------
# METRICS
# --------------------------------------------------

col1, col2, col3, col4, col5 = st.columns(5)

with col1:
    st.metric("Cloud Assets", "—")

with col2:
    st.metric("EC2 Instances", "—")

with col3:
    st.metric("S3 Buckets", "—")

with col4:
    st.metric("IAM Users", "—")

with col5:
    st.metric("Security Findings", "—")

st.caption(
    "Metrics will populate from the latest successful AWS scan."
)

st.divider()

# --------------------------------------------------
# MAIN DASHBOARD
# --------------------------------------------------

left, right = st.columns([1.5, 1])

with left:
    st.subheader("Security Monitoring")

    with st.container(border=True):
        st.markdown("### Cloud Security Posture")
        st.write(
            "Your security posture will be calculated from "
            "the checks implemented in CloudSentinel."
        )

        st.info(
            "No current security score is displayed until "
            "scan results are available."
        )

    with st.container(border=True):
        st.markdown("### Latest Scan")
        results = st.session_state.get("scan_results")

        if results is None:
            st.write("No scan results available yet.")
        else:
            st.success("Scan results are available in this session.")

with right:
    st.subheader("Quick Actions")

    with st.container(border=True):
        st.markdown("### Start Security Scan")
        st.write(
            "Inspect supported AWS services using your "
            "read-only security credentials."
        )

        if st.button("Open Scan Center", use_container_width=True):
            st.switch_page("pages/2_Scan_Center.py")

    with st.container(border=True):
        st.markdown("### Investigate Findings")
        st.write(
            "Review detected risks, evidence and remediation guidance."
        )

        if st.button("View Findings", use_container_width=True):
            st.switch_page("pages/5_Findings.py")

st.divider()

# --------------------------------------------------
# FOOTER
# --------------------------------------------------

st.caption(
    "CloudSentinel | Secure. Monitor. Detect. Respond."
)

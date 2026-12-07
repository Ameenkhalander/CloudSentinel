
import streamlit as st
import pandas as pd
import plotly.express as px
import boto3
from datetime import datetime

from scanners.aws_inventory import get_ec2_inventory
from scanners.s3_inventory import get_s3_inventory
from scanners.s3_security import scan_s3_security
from scanners.iam_security import scan_iam_users

from detection.finding_engine import (
    evaluate_s3_security,
    evaluate_iam_security,
)


# ---------------- PAGE CONFIGURATION ----------------

st.set_page_config(
    page_title="CloudSentinel | Security Operations",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ---------------- CUSTOM DESIGN ----------------

st.markdown("""
<style>
.stApp {
    background: #080f1c;
    color: #e8eef8;
}
[data-testid="stSidebar"] {
    background: #0d1728;
}
.block-container {
    max-width: 1500px;
    padding-top: 2rem;
}
.hero {
    background: linear-gradient(115deg, #102b49, #10213b 55%, #123c50);
    border: 1px solid #244766;
    padding: 30px;
    border-radius: 18px;
    margin-bottom: 25px;
}
.hero h1 {
    color: white;
    font-size: 32px;
    font-weight: 800;
}
.hero p {
    color: #a9c5df;
}
.kpi {
    background: #111e30;
    border: 1px solid #23364d;
    border-radius: 15px;
    padding: 20px;
    min-height: 120px;
}
.kpi-label {
    color: #9aafc6;
    font-size: 13px;
}
.kpi-value {
    color: #f1f6fc;
    font-size: 30px;
    font-weight: 800;
}
.section-title {
    font-size: 20px;
    font-weight: 700;
    margin: 24px 0 12px;
}
</style>
""", unsafe_allow_html=True)


# ---------------- AWS DATA COLLECTION ----------------

aws_connected = False
aws_error = None
identity = {}

ec2_instances = []
s3_buckets = []
s3_security = []
iam_users = []
findings_list = []

try:
    session = boto3.Session()

    identity = session.client("sts").get_caller_identity()

    ec2_instances = get_ec2_inventory(session=session)
    s3_buckets = get_s3_inventory(session=session)
    s3_security = scan_s3_security(session=session)
    iam_users = scan_iam_users(session=session)

    s3_findings = evaluate_s3_security(s3_security)
    iam_findings = evaluate_iam_security(iam_users)

    findings_list = s3_findings + iam_findings

    aws_connected = True

except Exception as error:
    aws_error = str(error)


# ---------------- DATA PREPARATION ----------------

assets = []

for bucket in s3_buckets:
    assets.append({
        "Asset Name": bucket["bucket_name"],
        "Resource Type": "S3 Bucket",
        "Region": bucket["region"],
        "Status": "Discovered",
    })

for instance in ec2_instances:
    assets.append({
        "Asset Name": instance["instance_id"],
        "Resource Type": "EC2 Instance",
        "Region": instance["region"],
        "Status": instance["state"],
    })

for user in iam_users:
    assets.append({
        "Asset Name": user["username"],
        "Resource Type": "IAM User",
        "Region": "Global",
        "Status": "Discovered",
    })

assets_df = pd.DataFrame(
    assets,
    columns=[
        "Asset Name",
        "Resource Type",
        "Region",
        "Status",
    ],
)

findings_df = pd.DataFrame(
    findings_list,
    columns=[
        "resource",
        "resource_type",
        "title",
        "severity",
        "risk_score",
        "confidence",
        "description",
        "recommendation",
    ],
)


# ---------------- SIDEBAR ----------------

with st.sidebar:

    st.markdown("# 🛡️ CloudSentinel")
    st.caption("CLOUD SECURITY PLATFORM")
    st.divider()

    page = st.radio(
        "NAVIGATION",
        [
            "Overview",
            "Security Findings",
            "Cloud Assets",
            "S3 Security",
            "IAM Security",
            "About Project",
        ],
    )

    st.divider()
    st.markdown("### SYSTEM STATUS")

    if aws_connected:
        st.success("AWS Connected")
        st.success("Live AWS Data")
        st.caption(
            f"Account: {identity.get('Account', 'Unknown')}"
        )
    else:
        st.error("AWS Connection Failed")
        st.warning("Live data unavailable")

    st.caption("CloudSentinel v1.0.0")
    st.caption("Read-only AWS monitoring")


# ---------------- HEADER ----------------

st.markdown("""
<div class="hero">
    <p>CLOUD SECURITY / SECURITY OPERATIONS</p>
    <h1>Security Command Center</h1>
    <p>
        Monitor cloud infrastructure, discover assets
        and investigate security risks.
    </p>
</div>
""", unsafe_allow_html=True)

if aws_error:
    st.error(f"AWS scan failed: {aws_error}")
    st.info(
        "If your SSO session expired, run "
        "`aws sso login --profile cloudsentinel` in PowerShell."
    )


# ---------------- OVERVIEW ----------------

if page == "Overview":

    st.markdown(
        '<div class="section-title">Security Overview</div>',
        unsafe_allow_html=True,
    )

    columns = st.columns(5)

    metrics = [
        ("TOTAL ASSETS", len(assets_df)),
        ("S3 BUCKETS", len(s3_buckets)),
        ("EC2 INSTANCES", len(ec2_instances)),
        ("IAM USERS", len(iam_users)),
        ("SECURITY FINDINGS", len(findings_df)),
    ]

    for col, (label, value) in zip(columns, metrics):
        with col:
            st.markdown(f"""
            <div class="kpi">
                <div class="kpi-label">{label}</div>
                <div class="kpi-value">{value}</div>
            </div>
            """, unsafe_allow_html=True)

    st.markdown(
        '<div class="section-title">AWS Inventory</div>',
        unsafe_allow_html=True,
    )

    left, right = st.columns(2)

    with left:
        st.subheader("Assets by Type")

        if not assets_df.empty:
            counts = (
                assets_df["Resource Type"]
                .value_counts()
                .reset_index()
            )
            counts.columns = ["Resource Type", "Count"]

            fig = px.pie(
                counts,
                names="Resource Type",
                values="Count",
                hole=0.6,
            )
            fig.update_layout(template="plotly_dark")
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No AWS assets were discovered.")

    with right:
        st.subheader("Security Findings by Severity")

        if not findings_df.empty:
            counts = (
                findings_df["severity"]
                .str.upper()
                .value_counts()
                .reset_index()
            )
            counts.columns = ["Severity", "Count"]

            fig = px.bar(
                counts,
                x="Severity",
                y="Count",
                color="Severity",
            )
            fig.update_layout(template="plotly_dark")
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.success(
                "No findings from the implemented security checks."
            )

    st.markdown(
        '<div class="section-title">Recent Security Findings</div>',
        unsafe_allow_html=True,
    )

    if not findings_df.empty:
        st.dataframe(
            findings_df[
                [
                    "resource",
                    "resource_type",
                    "title",
                    "severity",
                    "risk_score",
                ]
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info(
            "No findings generated by the current detection rules."
        )

    st.caption(
        "Metrics are derived from live AWS scans when connected."
    )


# ---------------- SECURITY FINDINGS ----------------

elif page == "Security Findings":

    st.subheader("Security Findings")

    st.caption(
        "Findings generated by CloudSentinel's current S3 and IAM rules."
    )

    if not findings_df.empty:
        severity_options = sorted(
            findings_df["severity"].unique()
        )

        selected = st.multiselect(
            "Filter by severity",
            severity_options,
            default=severity_options,
        )

        filtered = findings_df[
            findings_df["severity"].isin(selected)
        ]

        st.dataframe(
            filtered,
            use_container_width=True,
            hide_index=True,
        )

        st.metric(
            "Total displayed findings",
            len(filtered),
        )
    else:
        st.success(
            "No findings detected by the current checks."
        )

    st.caption(
        "This is not yet a complete AWS security assessment. "
        "Only implemented detection rules are evaluated."
    )


# ---------------- CLOUD ASSETS ----------------

elif page == "Cloud Assets":

    st.subheader("Cloud Asset Inventory")

    st.caption(
        "Resources discovered from your AWS account."
    )

    if not assets_df.empty:
        st.dataframe(
            assets_df,
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info(
            "No assets were returned by the AWS inventory scanners."
        )

    st.subheader("EC2 Instance Details")

    if ec2_instances:
        st.dataframe(
            pd.DataFrame(ec2_instances),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info(
            "No EC2 instances found in ap-south-1."
        )

    st.subheader("S3 Bucket Inventory")

    if s3_buckets:
        st.dataframe(
            pd.DataFrame(s3_buckets),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No S3 buckets found.")

    st.subheader("IAM User Inventory")

    if iam_users:
        iam_display = [
            {
                "Username": user["username"],
                "Console Access": user["console_access"],
                "MFA Enabled": user["mfa_enabled"],
                "Active Access Keys": user["active_access_keys"],
            }
            for user in iam_users
        ]

        st.dataframe(
            pd.DataFrame(iam_display),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info(
            "No traditional IAM users were returned by the scanner. "
            "IAM Identity Center users are not necessarily IAM users."
        )


# ---------------- S3 SECURITY ----------------

elif page == "S3 Security":

    st.subheader("S3 Security Assessment")

    st.caption(
        "Bucket-level public access protections and default encryption."
    )

    if s3_security:
        st.dataframe(
            pd.DataFrame(s3_security),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No S3 security results available.")

    st.warning(
        "These checks do not independently establish effective public access. "
        "Bucket policies, ACLs and account-level controls require further assessment."
    )


# ---------------- IAM SECURITY ----------------

elif page == "IAM Security":

    st.subheader("IAM Security Assessment")

    st.caption(
        "Traditional IAM users, MFA registration and access key age."
    )

    if iam_users:

        iam_display = []

        for user in iam_users:
            iam_display.append({
                "Username": user["username"],
                "Console Access": user["console_access"],
                "MFA Enabled": user["mfa_enabled"],
                "Active Keys": user["active_access_keys"],
                "Old Active Keys": len(user["old_active_keys"]),
            })

        st.dataframe(
            pd.DataFrame(iam_display),
            use_container_width=True,
            hide_index=True,
        )

        iam_findings_df = findings_df[
            findings_df["resource_type"] == "IAM User"
        ]

        st.subheader("IAM Security Findings")

        if not iam_findings_df.empty:
            st.dataframe(
                iam_findings_df,
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.success(
                "No findings from the implemented IAM checks."
            )

    else:
        st.info(
            "No traditional IAM users were returned. "
            "IAM Identity Center users are not listed by the IAM ListUsers API."
        )


# ---------------- ABOUT PROJECT ----------------

elif page == "About Project":

    st.subheader("About CloudSentinel")

    st.write("""
    CloudSentinel is a cloud security monitoring and threat detection platform.

    **Implemented features**

    - AWS authentication using IAM Identity Center and Boto3
    - EC2 instance inventory discovery
    - S3 bucket inventory discovery
    - S3 public-access configuration checks
    - S3 default encryption checks
    - IAM user security assessment
    - MFA registration checks
    - Active access key age checks
    - Rule-based security findings
    - Combined S3 and IAM security dashboard

    **Technology stack**

    - Python and Boto3
    - Streamlit
    - Pandas and Plotly
    - AWS IAM Identity Center

    **Current limitations**

    - AWS integration is read-only
    - IAM Identity Center users are not included in the traditional IAM user scanner
    - Detection coverage is limited to implemented rules
    - ML anomaly detection and automated response are not yet implemented
    """)


# ---------------- FOOTER ----------------

st.divider()

st.caption(
    f"CloudSentinel | "
    f"{'Live AWS Environment' if aws_connected else 'AWS Unavailable'} "
    f"| Last refreshed: {datetime.now().strftime('%d %b %Y, %H:%M:%S')}"
)

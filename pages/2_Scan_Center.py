
import boto3
import pandas as pd
import streamlit as st
from datetime import datetime

from scanners.aws_inventory import get_ec2_inventory
from scanners.s3_inventory import get_s3_inventory
from scanners.s3_security import scan_s3_security
from scanners.iam_security import scan_iam_users

from detection.finding_engine import (
    evaluate_s3_security,
    evaluate_iam_security,
)

# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.title("Scan Center")
st.caption(
    "Cloud infrastructure discovery and security assessment."
)

st.divider()

# --------------------------------------------------
# AWS CONFIGURATION
# --------------------------------------------------

region = st.session_state.get(
    "selected_region",
    "ap-south-1"
)

col1, col2 = st.columns(2)

with col1:
    st.markdown("### AWS Environment")
    st.code(region)

with col2:
    st.markdown("### Authentication")
    st.write(
        "Uses the AWS credentials available to the application."
    )

st.divider()

# --------------------------------------------------
# SCAN CONTROLS
# --------------------------------------------------

st.subheader("Security Assessment")

st.write(
    "Run read-only security checks against your configured AWS account."
)

run_scan = st.button(
    "Start AWS Security Scan",
    type="primary",
    use_container_width=True
)

# --------------------------------------------------
# EXECUTE SCANS
# --------------------------------------------------

if run_scan:

    scan_results = {
        "ec2": [],
        "s3": [],
        "s3_security": [],
        "iam": [],
        "findings": [],
        "errors": [],
        "timestamp": datetime.now().strftime(
            "%d %B %Y, %I:%M:%S %p"
        ),
    }

    try:
        session = boto3.Session(region_name=region)

        # Verify AWS identity
        with st.spinner("Verifying AWS identity..."):
            identity = session.client("sts").get_caller_identity()

        st.session_state.aws_connected = True
        st.session_state.aws_identity = {
            "account": identity.get("Account"),
            "arn": identity.get("Arn"),
        }

        # EC2 INVENTORY
        with st.spinner("Scanning EC2 instances..."):
            try:
                scan_results["ec2"] = get_ec2_inventory(session)
            except Exception as exc:
                scan_results["errors"].append(
                    f"EC2 scan: {exc}"
                )

        # S3 INVENTORY
        with st.spinner("Discovering S3 buckets..."):
            try:
                scan_results["s3"] = get_s3_inventory(session)
            except Exception as exc:
                scan_results["errors"].append(
                    f"S3 inventory: {exc}"
                )

        # S3 SECURITY
        with st.spinner("Checking S3 security configurations..."):
            try:
                scan_results["s3_security"] = scan_s3_security(
                    session
                )
            except Exception as exc:
                scan_results["errors"].append(
                    f"S3 security: {exc}"
                )

        # IAM SECURITY
        with st.spinner("Auditing IAM users..."):
            try:
                scan_results["iam"] = scan_iam_users(session)
            except Exception as exc:
                scan_results["errors"].append(
                    f"IAM scan: {exc}"
                )

        # SECURITY FINDINGS
        try:
            s3_findings = evaluate_s3_security(
                scan_results["s3_security"]
            )

            iam_findings = evaluate_iam_security(
                scan_results["iam"]
            )

            scan_results["findings"] = (
                s3_findings + iam_findings
            )

        except Exception as exc:
            scan_results["errors"].append(
                f"Finding engine: {exc}"
            )

        # SAVE RESULTS FOR OTHER PAGES
        st.session_state.scan_results = scan_results

        st.session_state.last_scan_time = (
            scan_results["timestamp"]
        )

        st.success("AWS scan process completed.")

    except Exception as exc:
        st.session_state.aws_connected = False
        st.error(
            f"AWS authentication failed: {exc}"
        )

# --------------------------------------------------
# DISPLAY RESULTS
# --------------------------------------------------

results = st.session_state.get("scan_results")

if results:

    st.divider()

    st.subheader("Latest Scan Results")

    st.caption(
        f"Last scan: {results['timestamp']}"
    )

    ec2_count = len(results["ec2"])
    s3_count = len(results["s3"])
    iam_count = len(results["iam"])
    findings_count = len(results["findings"])

    total_assets = ec2_count + s3_count + iam_count

    c1, c2, c3, c4, c5 = st.columns(5)

    c1.metric("Total Assets", total_assets)
    c2.metric("EC2 Instances", ec2_count)
    c3.metric("S3 Buckets", s3_count)
    c4.metric("IAM Users", iam_count)
    c5.metric("Findings", findings_count)

    st.divider()

    # ACCOUNT INFORMATION
    identity = st.session_state.get("aws_identity", {})

    with st.expander("AWS Account Information"):
        st.write(
            "Account ID:",
            identity.get("account", "Unavailable")
        )

        st.write(
            "Authenticated identity:",
            identity.get("arn", "Unavailable")
        )

    # SCAN TABLES
    tabs = st.tabs([
        "EC2",
        "S3",
        "S3 Security",
        "IAM",
        "Findings",
    ])

    datasets = [
        results["ec2"],
        results["s3"],
        results["s3_security"],
        results["iam"],
        results["findings"],
    ]

    for tab, data in zip(tabs, datasets):
        with tab:
            if data:
                st.dataframe(
                    pd.DataFrame(data),
                    use_container_width=True,
                    hide_index=True
                )
            else:
                st.info(
                    "No records returned by this scan."
                )

    # ERRORS
    if results["errors"]:
        st.warning(
            "Some scanning operations could not be completed."
        )

        for error in results["errors"]:
            st.write(f"- {error}")

else:

    st.info(
        "No scan results available. "
        "Select Start AWS Security Scan to begin."
    )

# --------------------------------------------------
# FOOTER
# --------------------------------------------------

st.divider()

st.caption(
    "CloudSentinel | Read-only AWS security assessment"
)

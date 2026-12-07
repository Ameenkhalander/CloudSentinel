
def evaluate_s3_security(scan_results: list[dict]) -> list[dict]:
    """Convert S3 security scan results into actionable findings."""

    findings = []

    for bucket in scan_results:
        bucket_name = bucket.get("bucket_name", "Unknown")

        public_access_settings = [
            "block_public_acls",
            "ignore_public_acls",
            "block_public_policy",
            "restrict_public_buckets",
        ]

        missing_settings = [
            setting
            for setting in public_access_settings
            if not bucket.get(setting, False)
        ]

        if missing_settings:
            findings.append({
                "resource": bucket_name,
                "resource_type": "S3 Bucket",
                "title": "S3 public access protection incomplete",
                "severity": "HIGH",
                "risk_score": 90,
                "confidence": "High",
                "description": (
                    f"S3 bucket '{bucket_name}' has missing or disabled "
                    f"public access block settings: {', '.join(missing_settings)}."
                ),
                "recommendation": (
                    "Review the bucket's public access requirements and "
                    "enable the appropriate S3 Block Public Access settings."
                ),
            })

        if not bucket.get("encryption"):
            findings.append({
                "resource": bucket_name,
                "resource_type": "S3 Bucket",
                "title": "S3 default encryption not configured",
                "severity": "MEDIUM",
                "risk_score": 65,
                "confidence": "High",
                "description": (
                    f"S3 bucket '{bucket_name}' does not have "
                    "default encryption configured."
                ),
                "recommendation": (
                    "Configure default encryption for the bucket "
                    "using an appropriate encryption method."
                ),
            })

    return findings


def evaluate_iam_security(users: list[dict]) -> list[dict]:
    """Convert IAM scan results into actionable security findings."""

    findings = []

    for user in users:
        username = user["username"]

        if user.get("console_access") and not user.get("mfa_enabled"):
            findings.append({
                "resource": username,
                "resource_type": "IAM User",
                "title": "Console access without MFA",
                "severity": "HIGH",
                "risk_score": 85,
                "confidence": "High",
                "description": (
                    f"IAM user '{username}' has console access "
                    "but no registered MFA device was detected."
                ),
                "recommendation": (
                    "Review the user's access requirements and "
                    "enable an appropriate MFA method."
                ),
            })

        for key in user.get("old_active_keys", []):
            findings.append({
                "resource": username,
                "resource_type": "IAM User",
                "title": "Old active access key",
                "severity": "MEDIUM",
                "risk_score": 60,
                "confidence": "High",
                "description": (
                    f"An active access key for '{username}' "
                    f"is {key['age_days']} days old."
                ),
                "recommendation": (
                    "Review whether the key is still required. "
                    "If appropriate, rotate it using a controlled process."
                ),
            })

    return findings

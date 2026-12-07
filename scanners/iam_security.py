
from datetime import datetime, timezone

from botocore.exceptions import BotoCoreError, ClientError
from core.aws_client import create_aws_session


def scan_iam_users(session=None) -> list[dict]:
    """Collect IAM user security information using read-only API calls."""

    session = session or create_aws_session()
    iam = session.client("iam")

    results = []
    paginator = iam.get_paginator("list_users")

    try:
        for page in paginator.paginate():

            for user in page.get("Users", []):
                username = user["UserName"]

                # Check whether console login is configured.
                console_access = False

                try:
                    iam.get_login_profile(UserName=username)
                    console_access = True

                except ClientError as error:
                    if error.response["Error"]["Code"] != "NoSuchEntity":
                        raise

                # Check registered MFA devices.
                mfa_devices = iam.list_mfa_devices(
                    UserName=username
                ).get("MFADevices", [])

                # Check access keys.
                access_keys = iam.list_access_keys(
                    UserName=username
                ).get("AccessKeyMetadata", [])

                active_keys = [
                    key for key in access_keys
                    if key.get("Status") == "Active"
                ]

                old_active_keys = []

                for key in active_keys:
                    created = key.get("CreateDate")

                    if created:
                        age_days = (
                            datetime.now(timezone.utc) - created
                        ).days

                        if age_days > 90:
                            old_active_keys.append({
                                "access_key_id": key["AccessKeyId"],
                                "age_days": age_days,
                            })

                results.append({
                    "username": username,
                    "user_id": user.get("UserId"),
                    "created_at": str(user.get("CreateDate", "")),
                    "console_access": console_access,
                    "mfa_enabled": len(mfa_devices) > 0,
                    "mfa_device_count": len(mfa_devices),
                    "active_access_keys": len(active_keys),
                    "old_active_keys": old_active_keys,
                })

        return results

    except (ClientError, BotoCoreError) as error:
        raise RuntimeError(
            f"IAM security scan failed: {error}"
        ) from error

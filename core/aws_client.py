import boto3
from botocore.exceptions import BotoCoreError, ClientError


def create_aws_session(
    profile_name: str | None = None,
    region_name: str | None = None,
) -> boto3.Session:
    """Create an AWS session using the configured AWS credentials."""
    options = {}

    if profile_name:
        options["profile_name"] = profile_name

    if region_name:
        options["region_name"] = region_name

    return boto3.Session(**options)


def get_aws_identity(session: boto3.Session | None = None) -> dict:
    """Return the identity associated with the current AWS session."""
    session = session or create_aws_session()
    return session.client("sts").get_caller_identity()

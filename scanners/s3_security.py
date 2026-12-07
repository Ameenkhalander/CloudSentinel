from botocore.exceptions import ClientError

from core.aws_client import create_aws_session


def scan_s3_security(session=None) -> list[dict]:
    """Check S3 public-access protections and default encryption."""

    session = session or create_aws_session()
    s3 = session.client("s3")
    results = []

    settings_map = {
        "BlockPublicAcls": "block_public_acls",
        "IgnorePublicAcls": "ignore_public_acls",
        "BlockPublicPolicy": "block_public_policy",
        "RestrictPublicBuckets": "restrict_public_buckets",
    }

    response = s3.list_buckets()

    for bucket in response.get("Buckets", []):
        name = bucket["Name"]

        result = {
            "bucket_name": name,
            "public_access_block_configured": False,
            **{field: False for field in settings_map.values()},
            "default_encryption_enabled": False,
            "encryption_algorithm": None,
        }

        try:
            config = s3.get_public_access_block(
                Bucket=name
            )["PublicAccessBlockConfiguration"]

            result["public_access_block_configured"] = True

            for aws_key, result_key in settings_map.items():
                result[result_key] = config.get(aws_key, False)

        except ClientError as error:
            if error.response["Error"]["Code"] not in [
                "NoSuchPublicAccessBlockConfiguration",
                "NoSuchPublicAccessBlockConfigurationException",
            ]:
                raise

        try:
            encryption = s3.get_bucket_encryption(
                Bucket=name
            )["ServerSideEncryptionConfiguration"]

            rules = encryption.get("Rules", [])

            if rules:
                result["default_encryption_enabled"] = True
                result["encryption_algorithm"] = (
                    rules[0]
                    .get("ApplyServerSideEncryptionByDefault", {})
                    .get("SSEAlgorithm")
                )

        except ClientError as error:
            if error.response["Error"]["Code"] != (
                "ServerSideEncryptionConfigurationNotFoundError"
            ):
                raise

        results.append(result)

    return results

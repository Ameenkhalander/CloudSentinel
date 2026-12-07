from botocore.exceptions import BotoCoreError, ClientError

from core.aws_client import create_aws_session


def get_s3_inventory(session=None) -> list[dict]:
    """Retrieve S3 bucket inventory using read-only AWS permissions."""

    session = session or create_aws_session()
    s3 = session.client("s3")

    try:
        response = s3.list_buckets()
        buckets = []

        for bucket in response.get("Buckets", []):
            bucket_name = bucket["Name"]

            location = s3.get_bucket_location(
                Bucket=bucket_name
            ).get("LocationConstraint")

            buckets.append({
                "bucket_name": bucket_name,
                "creation_date": str(bucket.get("CreationDate", "")),
                "region": location or "us-east-1",
            })

        return buckets

    except (ClientError, BotoCoreError) as error:
        raise RuntimeError(f"S3 inventory scan failed: {error}") from error

from botocore.exceptions import BotoCoreError, ClientError

from core.aws_client import create_aws_session


def get_ec2_inventory(
    session=None,
    region_name: str = "ap-south-1",
) -> list[dict]:
    """Retrieve EC2 instance inventory using read-only AWS permissions."""

    session = session or create_aws_session(region_name=region_name)
    ec2 = session.client("ec2", region_name=region_name)

    instances = []
    paginator = ec2.get_paginator("describe_instances")

    try:
        for page in paginator.paginate():
            for reservation in page.get("Reservations", []):
                for instance in reservation.get("Instances", []):
                    tags = {
                        tag["Key"]: tag["Value"]
                        for tag in instance.get("Tags", [])
                    }

                    instances.append({
                        "instance_id": instance.get("InstanceId"),
                        "name": tags.get("Name", "Unnamed"),
                        "instance_type": instance.get("InstanceType"),
                        "state": instance.get("State", {}).get("Name"),
                        "public_ip": instance.get("PublicIpAddress"),
                        "private_ip": instance.get("PrivateIpAddress"),
                        "vpc_id": instance.get("VpcId"),
                        "subnet_id": instance.get("SubnetId"),
                        "launch_time": str(instance.get("LaunchTime", "")),
                        "region": region_name,
                    })

        return instances

    except (ClientError, BotoCoreError) as error:
        raise RuntimeError(f"EC2 inventory scan failed: {error}") from error

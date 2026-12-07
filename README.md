# 🛡️ CloudSentinel
### Intelligent Cloud Security Monitoring, Threat Detection & Incident Response Platform

**Secure. Monitor. Detect. Respond.**

CloudSentinel is a Python-based cloud security monitoring platform designed to discover cloud assets, inspect AWS security configurations, identify potential security misconfigurations, and present actionable security findings through an interactive dashboard.

The project integrates AWS services using **Boto3** and provides a centralized security overview using **Streamlit**.

It is being developed as a modular cloud security platform, with future plans for machine learning-based anomaly detection, security risk analysis, historical monitoring, compliance checks, and incident response workflows.

---

## 📌 Project Overview

Cloud environments contain multiple resources, identities, storage services, and configurations. Misconfigured resources can introduce security risks and expose sensitive information.

CloudSentinel aims to simplify cloud security monitoring by providing visibility into AWS resources and identifying selected security configuration weaknesses.

The platform currently focuses on:

- AWS cloud asset discovery.
- Amazon S3 security configuration monitoring.
- AWS IAM user security analysis.
- Rule-based security finding generation.
- Risk severity classification.
- Interactive security dashboards.

The long-term goal is to develop CloudSentinel into a comprehensive cloud security monitoring and threat detection platform.

## 🎯 Project Objectives

1. Discover and inventory AWS cloud resources.
2. Identify common cloud security misconfigurations.
3. Monitor S3 bucket public access protection.
4. Inspect S3 default encryption configurations.
5. Evaluate IAM user MFA configurations.
6. Identify potentially old active IAM access keys.
7. Generate structured security findings.
8. Display security information through an interactive dashboard.
9. Develop additional detection and incident response capabilities.

---

## 🚀 Features

### 1. AWS Cloud Asset Discovery

CloudSentinel connects to AWS through Boto3 and retrieves information about selected cloud resources.

Currently implemented:

- EC2 instance inventory.
- S3 bucket inventory.
- IAM user inventory.
- AWS account identity information.

### 2. Amazon S3 Security Monitoring

The S3 security scanner inspects selected bucket security configurations.

**Public Access Block Checks**

The scanner evaluates the following four settings:

- BlockPublicAcls
- IgnorePublicAcls
- BlockPublicPolicy
- RestrictPublicBuckets

**Default Encryption Checks**

The scanner checks whether default encryption is configured for an S3 bucket.

Potential findings include:

- Incomplete public access protection.
- Missing default encryption configuration.

### 3. AWS IAM Security Analysis

The IAM security scanner currently evaluates traditional IAM users.

Implemented checks include:

- Console access without detected MFA.
- Active access keys older than 90 days.

The scanner uses AWS IAM APIs to inspect user access and security configurations.

Note: IAM Identity Center users are not included in the current traditional IAM user inventory.

### 4. Rule-Based Security Finding Engine

CloudSentinel includes a finding engine that converts scanner results into structured security findings.

Each finding can contain:

| Field | Description |
|---|---|
| Resource | Affected AWS resource |
| Resource Type | Type of cloud resource |
| Title | Security issue identified |
| Severity | HIGH or MEDIUM |
| Risk Score | Rule-based numerical score |
| Confidence | Detection confidence label |
| Description | Explanation of the finding |
| Recommendation | Suggested security action |

The current implementation includes S3 and IAM security evaluation rules.

### 5. Interactive Streamlit Dashboard

The dashboard provides a centralized interface for viewing cloud security information.

Current dashboard sections include:

- Overview
- Security Findings
- Cloud Assets
- S3 Security
- IAM Security
- About Project

The overview displays metrics such as:

- Total Assets
- S3 Buckets
- EC2 Instances
- IAM Users
- Security Findings

---

## 🏗️ System Architecture

CloudSentinel follows a modular architecture that separates cloud scanning, security evaluation, and dashboard presentation.

```text
                 AWS CLOUD ENVIRONMENT
                          |
             +------------+------------+
             |            |            |
            EC2          S3           IAM
             |            |            |
             +------------+------------+
                          |
                    AWS Boto3 SDK
                          |
                 Cloud Resource Scanners
                          |
             +------------+------------+
             |            |            |
          EC2 Scan     S3 Scan      IAM Scan
             |            |            |
             +------------+------------+
                          |
                  Security Detection
                       Engine
                          |
                 Security Findings
                          |
                  Streamlit Dashboard
                          |
              Cloud Security Overview
```

### Application Modules

| Module | Responsibility |
|---|---|
| `app.py` | Main Streamlit application |
| `core/` | AWS client and session management |
| `scanners/` | AWS resource inventory and security scanners |
| `detection/` | Rule-based security finding evaluation |
| `ingestion/` | Future data ingestion functionality |
| `ml/` | Planned machine learning detection |
| `response/` | Planned incident response functionality |
| `compliance/` | Planned compliance assessment functionality |
| `reports/` | Planned reporting functionality |
| `ui/` | Future dashboard components |

---

## 🧰 Technology Stack

### Programming Language
- Python

### Cloud Platform
- Amazon Web Services (AWS)

### AWS Integration
- Boto3
- AWS CLI
- AWS IAM Identity Center (SSO)

### Dashboard and Visualization
- Streamlit
- Pandas
- Plotly

### Data Science and Machine Learning
- NumPy
- Scikit-learn

### Database and Backend
- SQLAlchemy
- SQLite (planned integration)

### Testing and Code Quality
- Pytest
- Moto
- Ruff
- Pytest-Cov

### Development Tools
- Visual Studio Code
- Git
- GitHub
- PowerShell

### Deployment and Infrastructure
- Docker
- Docker Compose
- Terraform (planned infrastructure development)

---

## 📂 Project Structure

```text
CloudSentinel/
│
├── app.py
│
├── core/
│   ├── __init__.py
│   └── aws_client.py
│
├── scanners/
│   ├── __init__.py
│   ├── aws_inventory.py
│   ├── s3_inventory.py
│   ├── s3_security.py
│   └── iam_security.py
│
├── detection/
│   ├── __init__.py
│   └── finding_engine.py
│
├── ingestion/
├── ml/
├── response/
├── compliance/
├── reports/
├── ui/
│
├── .streamlit/
│   ├── config.toml
│   └── secrets.toml.example
│
├── .env.example
├── .gitignore
├── .dockerignore
│
├── requirements.txt
├── requirements-dev.txt
├── pytest.ini
├── ruff.toml
│
├── Dockerfile
├── docker-compose.yml
│
├── LICENSE
└── README.md
```

---

## ⚙️ Installation and Setup

### Prerequisites

Install the following:

- Python 3.11 or later
- Git
- AWS CLI v2
- Visual Studio Code (recommended)
- An AWS account with an appropriately restricted read-only role

### Step 1: Clone the Repository

```bash
git clone https://github.com/Ameenkhalander/CloudSentinel.git
```

Navigate into the project:

```bash
cd CloudSentinel
```

### Step 2: Create a Virtual Environment

Windows PowerShell:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

### Step 3: Install Dependencies

```powershell
python -m pip install -r requirements.txt
```

For development and testing dependencies:

```powershell
python -m pip install -r requirements-dev.txt
```

### Step 4: Configure AWS Authentication

CloudSentinel uses Boto3 to communicate with AWS.

Configure an AWS IAM Identity Center profile:

```powershell
aws configure sso --profile cloudsentinel
```

Authenticate:

```powershell
aws sso login --profile cloudsentinel
```

Set the profile for the current PowerShell session:

```powershell
$env:AWS_PROFILE = "cloudsentinel"
```

Verify your AWS identity:

```powershell
aws sts get-caller-identity --profile cloudsentinel
```

Use an appropriately restricted read-only permission set.

### Step 5: Launch CloudSentinel

Start the Streamlit application:

```powershell
python -m streamlit run app.py
```

Open the local URL displayed in your terminal, normally:

```text
http://localhost:8501
```

---

## 🔐 Security Design

Security is an important consideration throughout CloudSentinel development.

Current design principles:

- Use AWS IAM Identity Center authentication.
- Prefer read-only AWS permissions.
- Avoid hardcoding AWS credentials.
- Exclude environment secrets from Git.
- Keep local virtual environments out of the repository.
- Use modular security scanning.
- Generate findings with actionable recommendations.
- Avoid making automatic changes to cloud resources.

CloudSentinel currently focuses on security inspection and reporting rather than modifying AWS infrastructure.

**Important:** The application is an educational and development project. Its findings should be validated before being used for production security decisions.

---

## 📊 Current Development Status

| Component | Status |
|---|---|
| Python project foundation | Completed |
| AWS CLI and SSO authentication | Completed |
| Boto3 AWS session integration | Completed |
| EC2 inventory | Implemented |
| S3 bucket inventory | Implemented |
| S3 public access checks | Implemented |
| S3 default encryption checks | Implemented |
| IAM user security scanner | Implemented |
| Rule-based S3 detection | Implemented |
| Rule-based IAM detection | Implemented |
| Streamlit dashboard | Implemented |
| EC2 security group analysis | Planned |
| Advanced IAM policy analysis | Planned |
| CloudTrail monitoring | Planned |
| RDS security monitoring | Planned |
| Machine learning anomaly detection | Planned |
| Risk correlation engine | Planned |
| SQLite scan history | Planned |
| PDF security reports | Planned |
| Incident response workflows | Planned |
| Automated testing expansion | Planned |
| Docker deployment validation | Planned |

---

## 🗺️ Development Roadmap

CloudSentinel is being developed incrementally.

### Phase 1 — Project Foundation
- Project architecture.
- Python environment.
- AWS CLI and SSO configuration.
- Boto3 integration.
- Initial Streamlit dashboard.

### Phase 2 — Cloud Security Scanning
- EC2 inventory.
- S3 inventory.
- S3 security checks.
- IAM security checks.
- Security finding engine.

### Phase 3 — Advanced Cloud Security
- EC2 security group analysis.
- IAM policy analysis.
- S3 bucket policy and ACL checks.
- Account-level security configuration checks.
- RDS security assessment.
- CloudTrail monitoring.

### Phase 4 — Intelligent Threat Detection
- Security event ingestion.
- Feature engineering.
- Anomaly detection using Isolation Forest.
- Unusual activity detection.
- Risk scoring and finding correlation.

### Phase 5 — Incident Response
- Incident classification.
- Response recommendations.
- Approval-based response workflows.
- Incident tracking and audit history.

### Phase 6 — Reporting and Deployment
- Historical scan records.
- PDF security reports.
- Dashboard improvements.
- Automated testing.
- Docker deployment.
- Documentation and release preparation.

---

## 🧪 Testing

CloudSentinel uses Pytest for testing.

Run the test suite:

```powershell
python -m pytest
```

Run with coverage:

```powershell
python -m pytest --cov=.
```

Testing will be expanded as additional scanners and detection modules are implemented.

---

## ⚠️ Current Limitations

CloudSentinel is under active development.

Current limitations include:

- Security coverage is limited to the checks explicitly implemented.
- Traditional IAM users are inspected; IAM Identity Center users are not included in that scanner.
- EC2 inventory is available, but advanced EC2 security analysis is not yet implemented.
- Machine learning detection is not yet implemented.
- Historical scan persistence is not yet implemented.
- Incident response actions are not yet implemented.
- The current finding engine uses predefined security rules.

The absence of a finding does not guarantee that a cloud resource is secure.

---

## 🎓 Project Purpose

CloudSentinel is being developed as a practical cloud cybersecurity project to explore:

- Cloud security monitoring.
- AWS security architecture.
- IAM security.
- Cloud misconfiguration detection.
- Python-based security automation.
- Threat detection engineering.
- Security dashboards.
- DevSecOps concepts.
- Incident response workflows.

The project is intended for educational, research, and portfolio development purposes.

---

## 🤝 Contributions

Suggestions, improvements, and contributions are welcome.

Potential contribution areas include:

- Additional AWS security scanners.
- New security detection rules.
- Dashboard improvements.
- Automated testing.
- Documentation.
- Cloud security research.

---

## 📜 License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

## 👨‍💻 Author

**Mohammed Ameen Khalandar**


Project Repository: [CloudSentinel](https://github.com/Ameenkhalander/CloudSentinel)

---

**CloudSentinel — Secure. Monitor. Detect. Respond.**

*Building a smarter approach to cloud security, one feature at a time.*

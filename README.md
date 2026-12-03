# DIGITAL SCAM SHIELD

A cloud-native cybersecurity platform for detecting and explaining phishing attempts, fraudulent SMS/WhatsApp messages, suspicious URLs, fake banking/KYC alerts, and screenshot-based scams.

## Architecture

```text
Browser / Client ([http://52.74.191.62](http://52.74.191.62))
        │
        ▼  EC2 Security Group: TCP 80 (HTTP) Open | Internal Ports Closed
[dss-frontend — nginx:1.27-alpine on 0.0.0.0:80]
   ├── /*       ──► React 18 + Vite + Tailwind CSS SOC Workbench
   └── /api/*   ──► Reverse Proxy ──► http://backend:8000/api/*
                                            │
                                            ▼  (dss_net internal bridge)
                                   [dss-backend — FastAPI + Tesseract OCR]
                                      ├── Explainable Risk Scoring Engine
                                      ├── Structured JSON Audit Logging
                                      └── boto3 via EC2 IAM Role (IMDSv2 Hop Limit 2)
                                            │
                                            ▼
                                   AWS DynamoDB: digital-scam-shield-scans (ap-southeast-1)


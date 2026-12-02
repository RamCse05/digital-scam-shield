export const INITIAL_RECENT_SCANS = [
  {
    id: 'SCN-1042',
    channel: 'URL',
    target: 'hxxp://sbi-kyc-update-verify[.]example',
    riskScore: 88,
    riskLevel: 'Critical',
    category: 'Fake Banking / KYC Phishing',
    timestamp: 'Preview Sample',
    indicators: [
      'Brand impersonation pattern in subdomain/slug',
      'Urgent KYC suspension language',
      'Non-official domain structure',
    ],
    explanation:
      'Preview layout sample showing how explainable indicators and risk reasoning will render once connected to the FastAPI detection engine.',
    recommendations: [
      'Do not enter banking credentials, OTPs, or PAN/Aadhaar details.',
      'Open the official bank website or app directly from trusted bookmarks.',
      'Report the suspicious message or link to your bank and cybercrime portal.',
    ],
  },
  {
    id: 'SCN-1041',
    channel: 'SMS / WhatsApp',
    target: 'Parcel held at hub — pay ₹49 re-delivery fee',
    riskScore: 67,
    riskLevel: 'High Risk',
    category: 'Delivery / Courier Fee Scam',
    timestamp: 'Preview Sample',
    indicators: [
      'Small fee request to unlock delivery',
      'Artificial urgency / missed-delivery pressure',
    ],
    explanation:
      'Preview layout sample illustrating High Risk classification and clear safety guidance.',
    recommendations: [
      'Verify shipment status directly inside the official courier app.',
      'Avoid paying small verification or re-attempt fees via unverified links.',
    ],
  },
  {
    id: 'SCN-1040',
    channel: 'Email',
    target: 'Monthly statement notification from vendor',
    riskScore: 12,
    riskLevel: 'Safe',
    category: 'Routine Notification',
    timestamp: 'Preview Sample',
    indicators: ['No high-risk credential or urgency lures detected in preview'],
    explanation:
      'Preview layout sample illustrating a low-risk baseline item.',
    recommendations: [
      'Always verify sender domain and avoid unexpected attachments.',
    ],
  },
]

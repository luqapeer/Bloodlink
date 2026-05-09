# BloodLink Pakistan

BloodLink Pakistan is a web-based blood donation platform that connects donors with patients and families in need across Pakistani cities.

## Implemented MVP (Phase 1 + requested auth/admin)

- Donor and requester **signup/signin** authentication
- Built-in **admin portal** account seeded from backend configuration
- Donor registration with validation:
  - Pakistani phone format (`03XX-XXXXXXX`)
  - Age 18-60
  - Last donation > 3 months (or first-time donor)
  - Health confirmations
- Emergency blood request creation with:
  - Auto request ID format (`BL-YYYYMMDD-XXXX`)
  - Urgency, status tracking, and rate limiting
- Smart matching (city + blood group + availability + donation eligibility)
- Masked donor info in match list with controlled contact reveal
- Notification log flow for WhatsApp/SMS/Email channels
- Donor dashboard (availability, away mode, impact stats)
- Admin overview, spam flagging, broadcast, CSV export
- Blood group compatibility checker API + UI
- Bilingual UI toggle (English/Urdu) and mobile-first responsive layout
- Data-at-rest encryption for sensitive phone values (AES-256-GCM)
- Basic CAPTCHA + request rate limiting safeguards

## Tech Stack

- **Backend:** Node.js + Express
- **Database:** SQLite (`data/bloodlink.db`)
- **Frontend:** HTML/CSS/Vanilla JS (single-page UI)

## Run Locally

```bash
npm install
npm start
```

Open: `http://localhost:3000`

## Key API Endpoints

- `POST /api/auth/signup`
- `POST /api/auth/signin`
- `POST /api/donors/register`
- `GET /api/donor/dashboard`
- `POST /api/requests`
- `GET /api/requests/:requestId/matches`
- `POST /api/requests/:requestId/contact/:donorId`
- `GET /api/admin/overview`
- `GET /api/admin/export.csv`
- `GET /api/compatibility/:bloodGroup`

## Deployment Notes

1. Deploy on any Node-compatible host (Render, Railway, VPS, etc.).
2. Set environment variable:
   - `BLOODLINK_ENCRYPTION_KEY` (strong random secret)
   - `BLOODLINK_ADMIN_EMAIL` and `BLOODLINK_ADMIN_PASSWORD` (optional override)
3. Ensure HTTPS termination at hosting/proxy layer.
4. Configure real providers by replacing mock notification handling with:
   - WhatsApp Business API
   - SMS gateway
   - Email service
5. Add scheduled backup for `data/bloodlink.db` (daily recommended).

## Disclaimer

BloodLink only connects donors and requesters. Always verify donor identity and hospital blood bank procedures before any donation.

# Women in Tech (WIT) — Form 34A Intake, Review & Approval Platform

A MySQL-backed web platform for Women in Tech (WIT) to register field agents, automatically resolve their polling-station records, collect Form 34A observations, and move submissions through **Intake → Review → Approval**.

> **Important:** This platform is not affiliated with, endorsed by, or part of the Independent Electoral and Boundaries Commission (IEBC). It does not declare official election results. It is a data collection and verification workflow tool.

## What was changed

- Rebranded the interface from **PeoplePower** to **Women in Tech (WIT)**.
- Added a **Women in Tech (WIT)** organization dropdown during registration.
- Replaced the JSON/serverless data store with **MySQL** as the application database.
- Added automatic polling-station lookup from the supplied 2022 polling-station PDF dataset.
- Added all **290 geographic constituencies** from the supplied source.
- Added **46,096 geographic polling-station records** from the supplied PDF. The source contains 46,229 station-code rows in total; the extra 133 are the special **Diaspora (291)** and **Prisons (292)** constituencies and are excluded from the 290 geographic constituency dataset.
- Registration automatically fills county, constituency and polling-station name when a valid polling-station code is entered.
- Uploads automatically use the station record from the database instead of trusting manually typed location names.
- Added admin candidate management: name, party and candidate picture.
- Candidate votes are dynamic; administrators can add or deactivate candidates without changing the form code.
- Added workflow labels: **Intake, Review, Approval**, plus Approved and Rejected outcomes.
- Added admin controls to move submissions between workflow stages.
- Added a detailed README and `.env.example`.
- Removed the Vercel/serverless deployment configuration so the project is designed for a normal Node.js + MySQL server.

## Source data

The location dataset was generated from the supplied file:

`rov_per_polling_station.pdf`

The PDF is a 712-page **Registered Voters Per Polling Stations for the 2022 General Election** document. Its table includes county, constituency, CAW, registration centre, polling-station code, polling-station name and registered voters. The application uses the location fields and polling-station codes for registration and submissions.

The application does **not** claim that this 2022 dataset represents the final polling-station configuration for a future election. If WIT receives a newer official dataset, replace/import it using the same location schema.

## Requirements

- Node.js 18+
- MySQL 8.x (or a compatible MySQL/MariaDB version supporting JSON columns)
- npm

## 1. Create the MySQL database

Run in MySQL:

```sql
CREATE DATABASE wit_election CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```

The application creates its tables automatically on first start.

## 2. Configure the environment

Copy `.env.example` to `.env` and set your MySQL details.

For a local development setup:

```text
MYSQL_HOST=127.0.0.1
MYSQL_PORT=3306
MYSQL_USER=root
MYSQL_PASSWORD=
MYSQL_DATABASE=wit_election
ADMIN_USER=admin
ADMIN_PASS=admin
```

**Change the admin password before production use. Do not commit `.env` to GitHub.**

## 3. Install and start

```bash
npm install
npm start
```

Open:

`http://localhost:3000`

Admin:

`http://localhost:3000/admin`

Default local development login:

- Username: `admin`
- Password: `admin`

The admin can enable Google Authenticator/TOTP from the admin panel.

## 4. First database startup

On the first successful connection, the server:

1. Creates the MySQL tables.
2. Imports the bundled Kenya polling-station dataset into the `locations` table.
3. Loads agents, candidates, submissions, security logs and audit entries.
4. Creates the admin account if no admin exists.

The location import is done once. Later restarts use MySQL.

## Registration workflow

1. Open **Login / Register**.
2. Select **Women in Tech (WIT)**.
3. Enter the polling-station code.
4. The system automatically fetches:
   - polling-station name
   - constituency
   - county
5. Complete the account registration.

API examples:

- `GET /api/locations/station/:code`
- `GET /api/locations/search?q=...`
- `GET /api/locations/stats`

## Form 34A workflow

1. Log in as an agent.
2. Enter a polling-station code.
3. The system fetches the official location record stored in MySQL.
4. Enter votes for the currently active candidates.
5. Upload the Form 34A image/document.
6. The record starts at **Intake**.
7. Admin moves it to **Review**.
8. Admin moves it to **Approval**.
9. Admin can mark the record **Approved** or **Rejected**.

The public tally excludes rejected records.

## Candidate management

From `/admin` → **Candidates**, an administrator can:

- Add candidate name.
- Add party name/abbreviation.
- Upload a candidate picture (JPG, PNG or WebP, up to 5 MB).
- Activate/deactivate candidates.
- Delete candidates.

Active candidates automatically appear on the agent Form 34A vote-entry screen.

## MySQL tables

- `locations` — constituency and polling-station master data.
- `agents` — registered field agents.
- `candidates` — candidate name, party and picture.
- `submissions` — Form 34A records and workflow stage.
- `security_log` — security events.
- `audit_chain` — append-only hash-chain events.
- `admins` — administrator accounts and optional TOTP settings.

## Security

- bcrypt password hashing.
- HttpOnly/SameSite sessions.
- Rate limiting.
- Helmet security headers.
- Input length/sanitisation checks.
- Upload type and size restrictions.
- SHA-256 file hashing and duplicate detection.
- Path traversal protection.
- MySQL-backed records instead of ephemeral serverless storage.
- Hash-chain audit trail.
- Optional Google Authenticator/TOTP for administrators.

## Important production notes

- Use HTTPS.
- Use a strong random `SESSION_SECRET`.
- Change `ADMIN_PASS` immediately.
- Do not commit `.env` or uploaded candidate images containing sensitive information.
- Use a dedicated MySQL user instead of `root` in production.
- Back up MySQL regularly.
- Review election/data-protection requirements before real deployment.
- The supplied location data is from the 2022 General Election source and should be replaced when a newer authoritative polling-station dataset becomes available.

## GitHub

Repository requested by the project owner:

https://github.com/Moswettta/peoplepower

This package is prepared for that repository, but the GitHub push itself must be performed from an authenticated Git environment. Before pushing, verify `.env` is ignored and that no real admin password or production database credentials are committed.

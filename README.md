# CaseVigil

## Cybersecurity Incident Response Management System with Risk Prioritisation

CaseVigil is a web-based cybersecurity incident reporting and response management system developed as a Final Year Project at Asia Pacific University (APU).

The system supports incident reporting, risk assessment, responder assignment, investigation management, resolution approval and incident closure.

## Technologies Used

- Frontend: HTML, CSS and JavaScript
- Backend: TypeScript and Hono
- Authentication: Better Auth
- Hosting: Cloudflare Workers
- Database: Cloudflare D1
- Evidence Storage: Cloudflare R2
- External Integrations: VirusTotal API and Telegram Bot API

## Main Features

- User registration and authentication
- Role-based access control
- Incident reporting and ticket tracking
- Risk assessment and prioritisation
- Responder assignment and investigation
- Resolution approval and incident closure
- Evidence upload and management
- Security scanning integration
- Incident dashboards and analytics
- Activity history and audit logging
- SLA tracking and Telegram notifications
- Account password management

## User Roles

1. Reporter
2. Security Analyst
3. Incident Responder

Administrative permissions are available to authorised users.

## Local Development

### Requirements

- Node.js and npm
- Cloudflare Wrangler
- Cloudflare D1 database
- Cloudflare R2 bucket

### Setup

Install dependencies:

```bash
npm install
```

Configure the required environment variables and Cloudflare resource bindings.

Apply the database migrations in the `migrations` directory to the local D1 database before starting the application.

Start the local development server:

```bash
npx wrangler dev
```

The application is typically available at:

http://localhost:8787

## Security

CaseVigil uses Better Auth for authentication and session management.

Additional security mechanisms include:

- Password hashing and minimum password length
- Sign-in rate limiting
- Password change functionality
- Role-based access control
- Incident-level authorisation
- Input validation
- Inactivity logout
- Evidence access restrictions
- Audit logging

Sensitive configuration values and local database files are excluded from Git version control.

## Project Information

Project Type: Undergraduate Final Year Project

Institution: Asia Pacific University of Technology & Innovation (APU)

The repository contains the application source code and database migrations. Live account credentials, production database backups and private API keys are not included.

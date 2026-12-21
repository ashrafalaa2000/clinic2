# Clinic Manager

Doctors, patients and visits, with a login screen and a SQLite database.
Only needs Python 3.8+ (no packages to install).

## Run
    python3 server.py
Open http://127.0.0.1:8000 and sign in with **admin / admin123**, then change the password (top right).

## Files
- server.py: web server, REST API, login/sessions, database (created as clinic.db on first run)
- static/index.html: the screens

## Features
- Login with hashed passwords (PBKDF2), HttpOnly session cookie, login throttling
- Roles: admin (manages users, can delete records) and staff (add/edit records)
- Double-booking check for a doctor at the same date and time
- Doctors/patients with visits can't be deleted (keeps history intact)

## Settings (environment variables)
PORT (8000), HOST (127.0.0.1; use 0.0.0.0 to allow other computers), CLINIC_DB (database path),
COOKIE_SECURE=1 (when served over HTTPS).

## Before real patient use
Serve it behind HTTPS (e.g. nginx/Caddy), back up clinic.db regularly, and follow your local health-data privacy rules.

# ZTS baza connector

Python client for interacting with baza.taborniki.si - the membership management system for Slovenian Scouts (Zveza tabornikov Slovenije).

## Features

- Automatic XSRF token management
- Session renewal before expiry
- Two-factor login with a built-in authenticator code generator
- Member search and creation
- Membership (clanarina) import for multiple members

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```python
#!/usr/bin/env python3
"""
Simple demo for using TabornikiClient from clanarina.py

STATUS CODES (from TabornikiClient):
    0  = Success (OK)
    1  = Login failed
    2  = Member not found
    3  = Member creation failed
    4  = Membership import failed
    5  = Network error
    6  = Invalid input
    7  = Session error
    8  = Permission denied
    9  = Unknown error
"""

from connector import TabornikiClient
from dotenv import load_dotenv
import os
load_dotenv()

# Create client with credentials
client = TabornikiClient(
    email=os.environ.get("CONNECTOR_EMAIL"),
    password=os.environ.get("CONNECTOR_PASSWORD")
)

# Login (returns status code, 0 = success)
status = client.login()
if status != 0:
    print(f"Login failed! Error: {client.last_error}")
    exit(1)

# ----- DEMO 1: Import membership for existing members -----
print("\n=== Import Membership Demo ===")
member_numbers = [2323, 23232] # Replace with actual member numbers from ROD
status = client.import_membership(member_numbers)
if status == 0:
    print("Import successful!")
else:
    print(f"Import failed (status {status}): {client.last_error}")

# ----- DEMO 2: Create a new member -----
print("\n=== Create Member Demo ===")
status, member_number = client.create_member(
    name="Janez",
    surname="Novak",
    sex="M",
    date_of_birth="2000-01-01",
    phone="+386 40 123 456",
    email="janez.novak@someemail.com",
    address="Glavna ulica 10",
    postal_code="5000"
)
if status == 0:
    print(f"Member created! Number: {member_number}")
else:
    print(f"Creation failed (status {status}): {client.last_error}")

# ----- DEMO 3: Search for a member -----
print("\n=== Search Member Demo ===")
status, member = client.search_member("Janez Novak")
if status == 0 and member:
    print(f"Found: {member['name']} {member['surname']} (#{member['number']})")
else:
    print(f"Search failed (status {status}): {client.last_error}")

# Logout when done
client.logout()
```

## Status Codes

| Code | Constant | Description |
|------|----------|-------------|
| 0 | `OK` | Success |
| 1 | `ERR_LOGIN` | Login failed |
| 2 | `ERR_NOT_FOUND` | Member not found |
| 3 | `ERR_CREATE_FAILED` | Member creation failed |
| 4 | `ERR_IMPORT_FAILED` | Membership import failed |
| 5 | `ERR_NETWORK` | Network error |
| 6 | `ERR_INVALID_INPUT` | Invalid input |
| 7 | `ERR_SESSION` | Session error |
| 8 | `ERR_PERMISSION` | Permission denied |
| 9 | `ERR_UNKNOWN` | Unknown error |

## Environment Variables

- `CONNECTOR_EMAIL` - Login email
- `CONNECTOR_PASSWORD` - Login password
- `CONNECTOR_TOTP_SECRET` - Authenticator app key (see below)

## Two-factor login

1. Log in to baza.taborniki.si as the connector account and open the account settings in the profile.
2. Turn on two-factor login. The site shows a QR code and a **Key**.
3. Save the key to `.env` as `CONNECTOR_TOTP_SECRET`. Treat it like a password.
4. Scan the same QR code with Google Authenticator and enter the code to confirm.
5. Store the recovery codes somewhere safe.

The connector then generates the codes itself. The server clock must be correct. If a code was already used, login waits up to 31 seconds for the next one and tries once more.

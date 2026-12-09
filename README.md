# Login Attempt Control System

A secure login system with account lockout, built with Python and Tkinter.

## Features

- Passwords stored only as **salted hashes** using `hashlib.pbkdf2_hmac`
- Secure comparison with `hmac.compare_digest`
- After **3 wrong attempts**, the account is locked for **5 minutes**
- Remaining lock time is shown to the user
- Counter resets after a successful login
- Same error message for unknown username and wrong password (prevents username enumeration)
- Every login attempt is logged to a file
- Clean GUI with dark checkered background and bright login panel

## Demo Accounts

| Username | Password                  |
|----------|---------------------------|
| alice    | correcthorsebatterystaple |
| bob      | s3cureP@ss!               |
| root     | toor                      |
| neo      | matrix                    |

## How to Run

1. Make sure you have **Python 3.8+** installed
2. Run the program:

```bash
python login_system.py
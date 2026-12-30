#!/usr/bin/env python3

from connector import TabornikiClient
from getpass import getpass
import time

key = getpass("Paste the key (it stays hidden) and press Enter: ").strip()
if not key:
    print("No key entered")
    exit(1)

client = TabornikiClient(totp_secret=key)

print("Press Ctrl+C to stop")
try:
    while True:
        code = client._generate_totp_code()
        remaining = client.TOTP_INTERVAL - int(time.time()) % client.TOTP_INTERVAL
        print(f"\rCode: {code}  (valid for {remaining:2d} s) ", end="", flush=True)
        time.sleep(1)
except ValueError:
    print("This is not a valid authenticator key")
    exit(1)
except KeyboardInterrupt:
    print()

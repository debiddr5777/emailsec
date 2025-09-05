#!/usr/bin/env python3
"""
One-time OAuth authorization script for Gmail API.
Opens a local server to complete consent and saves tokens to GMAIL_TOKEN_FILE.
"""

import os
import sys

# Ensure src on path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from google_auth_oauthlib.flow import InstalledAppFlow
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request
import json
from src.config.settings import settings

SCOPES = [
    'https://www.googleapis.com/auth/gmail.readonly',
    'https://www.googleapis.com/auth/gmail.send',
    'https://www.googleapis.com/auth/gmail.modify'
]

def main():
    os.makedirs(os.path.dirname(settings.gmail_token_file), exist_ok=True)
    os.makedirs(os.path.dirname(settings.gmail_client_secrets_file), exist_ok=True)

    flow = InstalledAppFlow.from_client_secrets_file(settings.gmail_client_secrets_file, SCOPES)
    creds = flow.run_local_server(port=0)

    data = {
        'access_token': creds.token,
        'refresh_token': creds.refresh_token,
        'scopes': SCOPES,
        'client_id': settings.gmail_client_id,
        'token_uri': 'https://oauth2.googleapis.com/token'
    }
    with open(settings.gmail_token_file, 'w', encoding='utf-8') as f:
        json.dump(data, f)
    try:
        os.chmod(settings.gmail_token_file, 0o600)
    except Exception:
        pass

    print(f"Tokens saved to {settings.gmail_token_file}")

if __name__ == '__main__':
    main()

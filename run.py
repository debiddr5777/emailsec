#!/usr/bin/env python3
"""
Email Security Analyzer - Main Entry Point

This script starts the Email Security Analyzer application which monitors Gmail
accounts in real-time and uses Google Gemini AI to detect email security threats.

Usage:
    python run.py

Environment Variables Required:
    - GMAIL_CLIENT_ID: Gmail API client ID
    - GMAIL_CLIENT_SECRET: Gmail API client secret
    - GMAIL_REFRESH_TOKEN: Gmail OAuth2 refresh token
    - GMAIL_ACCESS_TOKEN: Gmail OAuth2 access token
    - GOOGLE_GEMINI_API_KEY: Google Gemini AI API key
    - NOTIFICATION_EMAIL: Email address for security alerts
    - SMTP_USERNAME: SMTP username for sending alerts
    - SMTP_PASSWORD: SMTP password for sending alerts
    - SMTP_SERVER: SMTP server address
    - SMTP_PORT: SMTP server port (default: 587)
"""

import sys
import os

# Add src directory to Python path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from src.main import main

if __name__ == "__main__":
    main()

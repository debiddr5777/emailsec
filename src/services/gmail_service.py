import base64
import os
import email
import json
import time
from datetime import datetime, timedelta
from typing import List, Optional, Dict, Any
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

import google.auth
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
from loguru import logger

from src.config.settings import settings
from src.models.email_model import EmailData
from src.utils.logger import log_api_call, log_performance_metric

class GmailService:
    """Service for Gmail API integration with OAuth2 authentication"""
    
    SCOPES = [
        'https://www.googleapis.com/auth/gmail.readonly',
        'https://www.googleapis.com/auth/gmail.send',
        'https://www.googleapis.com/auth/gmail.modify'
    ]
    
    def __init__(self):
        self.service = None
        self.credentials = None
        self.last_history_id = None
        self._authenticate()
    
    def _authenticate(self):
        """Authenticate with Gmail API using OAuth2"""
        try:
            start_time = time.time()
            
            # Try to load credentials from token file first
            self.credentials = self._load_tokens_from_file()
            
            # If not found in file, fall back to environment variables
            if self.credentials is None:
                self.credentials = Credentials(
                    token=settings.gmail_access_token,
                    refresh_token=settings.gmail_refresh_token,
                    token_uri="https://oauth2.googleapis.com/token",
                    client_id=settings.gmail_client_id,
                    client_secret=settings.gmail_client_secret,
                    scopes=self.SCOPES
                )
            
            # Refresh token if expired
            if self.credentials.expired and self.credentials.refresh_token:
                before_refresh_token = self.credentials.refresh_token
                self.credentials.refresh(Request())
                logger.info("Gmail access token refreshed successfully")
                # Persist tokens if changed (handles refresh token rotation)
                self._save_tokens_to_file(self.credentials)
            
            # Build Gmail service
            self.service = build('gmail', 'v1', credentials=self.credentials)
            
            duration = time.time() - start_time
            log_performance_metric("gmail_authentication", duration, True)
            log_api_call("gmail", "authentication", duration)
            
            logger.info("Gmail service authenticated successfully")
            
        except Exception as e:
            logger.error(f"Gmail authentication failed: {e}")
            raise
    
    def _refresh_token_if_needed(self):
        """Refresh OAuth token if expired"""
        try:
            if self.credentials.expired and self.credentials.refresh_token:
                self.credentials.refresh(Request())
                logger.info("Gmail token refreshed")
                # Save updated tokens in case Google rotated refresh token
                self._save_tokens_to_file(self.credentials)
        except Exception as e:
            logger.error(f"Failed to refresh Gmail token: {e}")
            self._authenticate()

    def _load_tokens_from_file(self) -> Optional[Credentials]:
        """Load OAuth tokens from a local file if available"""
        try:
            token_path = settings.gmail_token_file
            if not token_path:
                return None
            if not os.path.exists(token_path):
                # Ensure directory exists for future saves
                os.makedirs(os.path.dirname(token_path), exist_ok=True)
                return None
            with open(token_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            creds = Credentials(
                token=data.get('access_token'),
                refresh_token=data.get('refresh_token') or settings.gmail_refresh_token,
                token_uri="https://oauth2.googleapis.com/token",
                client_id=settings.gmail_client_id,
                client_secret=settings.gmail_client_secret,
                scopes=self.SCOPES
            )
            return creds
        except Exception as e:
            logger.warning(f"Could not load tokens from file: {e}")
            return None

    def _save_tokens_to_file(self, creds: Credentials) -> None:
        """Persist access and refresh tokens to a local file securely"""
        try:
            token_path = settings.gmail_token_file
            if not token_path:
                return
            os.makedirs(os.path.dirname(token_path), exist_ok=True)
            data = {
                'access_token': creds.token,
                'refresh_token': creds.refresh_token or settings.gmail_refresh_token,
                'scopes': self.SCOPES,
                'client_id': settings.gmail_client_id,
                'token_uri': "https://oauth2.googleapis.com/token",
                'updated_at': datetime.utcnow().isoformat() + 'Z'
            }
            with open(token_path, 'w', encoding='utf-8') as f:
                json.dump(data, f)
            # Restrict file permissions (best-effort on non-POSIX systems)
            try:
                os.chmod(token_path, 0o600)
            except Exception:
                pass
            logger.info("Gmail OAuth tokens persisted to file")
        except Exception as e:
            logger.error(f"Failed to persist tokens to file: {e}")

    def send_email(self, to_address: str, subject: str, html_body: str, plain_body: Optional[str] = None) -> bool:
        """Send an email using Gmail API (no SMTP required)"""
        try:
            self._refresh_token_if_needed()
            msg = MIMEMultipart('alternative')
            msg['To'] = to_address
            msg['From'] = 'me'
            msg['Subject'] = subject
            msg['X-Analyzer-Generated'] = '1'

            if plain_body:
                msg.attach(MIMEText(plain_body, 'plain'))
            msg.attach(MIMEText(html_body, 'html'))

            raw = base64.urlsafe_b64encode(msg.as_bytes()).decode('utf-8')
            self.service.users().messages().send(userId='me', body={'raw': raw}).execute()
            logger.info(f"Sent analysis email to {to_address}")
            return True
        except HttpError as e:
            logger.error(f"Gmail send error: {e}")
            return False
        except Exception as e:
            logger.error(f"Failed to send email via Gmail API: {e}")
            return False
    
    def get_new_emails(self, max_results: int = 10) -> List[EmailData]:
        """Get new emails using Gmail API with incremental fetching"""
        try:
            start_time = time.time()
            self._refresh_token_if_needed()
            
            emails = []
            
            # Use history API for incremental fetching if we have a history ID
            if self.last_history_id:
                emails = self._get_emails_from_history()
            else:
                # First run - get only the most recent emails as requested
                emails = self._get_recent_emails(max_results)
            
            duration = time.time() - start_time
            log_performance_metric("gmail_fetch_emails", duration, True, count=len(emails))
            log_api_call("gmail", "fetch_emails", duration, count=len(emails))
            
            logger.info(f"Retrieved {len(emails)} new emails from Gmail")
            return emails
            
        except HttpError as e:
            if e.resp.status == 429:  # Rate limit exceeded
                logger.warning("Gmail API rate limit exceeded, waiting before retry")
                time.sleep(60)  # Wait 1 minute before retry
                return self.get_new_emails(max_results)
            else:
                logger.error(f"Gmail API error: {e}")
                raise
        except Exception as e:
            logger.error(f"Failed to get new emails: {e}")
            raise
    
    def _get_recent_emails(self, max_results: int) -> List[EmailData]:
        """Get recent emails from Gmail inbox"""
        try:
            # Get recent messages
            results = self.service.users().messages().list(
                userId='me',
                labelIds=['INBOX'],
                maxResults=max_results,
                q='-from:me -subject:"Analysis:" -header:X-Analyzer-Generated'
            ).execute()
            
            messages = results.get('messages', [])
            emails = []
            
            for message in messages:
                email_data = self._fetch_email_details(message['id'])
                if email_data:
                    emails.append(email_data)
            
            # Store history ID for incremental fetching
            if 'historyId' in results:
                self.last_history_id = results['historyId']
            
            return emails
            
        except Exception as e:
            logger.error(f"Failed to get recent emails: {e}")
            return []
    
    def _get_emails_from_history(self) -> List[EmailData]:
        """Get new emails using Gmail history API for incremental fetching"""
        try:
            results = self.service.users().history().list(
                userId='me',
                startHistoryId=self.last_history_id,
                historyTypes=['messageAdded']
            ).execute()
            
            emails = []
            history = results.get('history', [])
            
            for record in history:
                messages_added = record.get('messagesAdded', [])
                for message_added in messages_added:
                    message_id = message_added['message']['id']
                    email_data = self._fetch_email_details(message_id)
                    if email_data:
                        emails.append(email_data)
            
            # Update history ID
            if 'historyId' in results:
                self.last_history_id = results['historyId']
            
            return emails
            
        except Exception as e:
            logger.error(f"Failed to get emails from history: {e}")
            return []
    
    def _fetch_email_details(self, message_id: str) -> Optional[EmailData]:
        """Fetch detailed email information from Gmail API"""
        try:
            message = self.service.users().messages().get(
                userId='me',
                id=message_id,
                format='full'
            ).execute()
            
            return self._parse_gmail_message(message)
            
        except Exception as e:
            logger.error(f"Failed to fetch email details for {message_id}: {e}")
            return None
    
    def _parse_gmail_message(self, message: Dict[str, Any]) -> Optional[EmailData]:
        """Parse Gmail message into EmailData model"""
        try:
            headers = message.get('payload', {}).get('headers', [])
            header_dict = {h['name']: h['value'] for h in headers}

            # Skip analyzer-generated or self-sent messages
            if self._should_skip_message(header_dict):
                logger.debug("Skipping analyzer-generated/self-sent message")
                return None
            
            # Extract basic email information
            subject = header_dict.get('Subject', 'No Subject')
            sender = header_dict.get('From', 'Unknown Sender')
            recipient = header_dict.get('To', 'Unknown Recipient')
            date_str = header_dict.get('Date', '')
            
            # Parse date
            try:
                date_received = email.utils.parsedate_to_datetime(date_str)
            except:
                date_received = datetime.now()
            
            # Extract email body
            text_body, html_body = self._extract_email_body(message.get('payload', {}))
            
            # Extract attachments
            attachments = self._extract_attachments(message.get('payload', {}))
            
            email_data = EmailData(
                message_id=message['id'],
                thread_id=message.get('threadId'),
                subject=subject,
                sender=sender,
                recipient=recipient,
                date_received=date_received,
                text_body=text_body,
                html_body=html_body,
                headers=header_dict,
                attachments=attachments
            )
            
            return email_data
            
        except Exception as e:
            logger.error(f"Failed to parse Gmail message: {e}")
            return None
    
    def _extract_email_body(self, payload: Dict[str, Any]) -> tuple[Optional[str], Optional[str]]:
        """Extract text and HTML body from email payload"""
        text_body = None
        html_body = None
        
        try:
            if 'body' in payload and payload['body'].get('data'):
                # Single part message
                data = payload['body']['data']
                mime_type = payload['body'].get('mimeType', 'text/plain')
                
                if mime_type == 'text/html':
                    html_body = base64.urlsafe_b64decode(data).decode('utf-8')
                else:
                    text_body = base64.urlsafe_b64decode(data).decode('utf-8')
            
            elif 'parts' in payload:
                # Multipart message
                for part in payload['parts']:
                    if part.get('mimeType') == 'text/plain' and part['body'].get('data'):
                        text_body = base64.urlsafe_b64decode(part['body']['data']).decode('utf-8')
                    elif part.get('mimeType') == 'text/html' and part['body'].get('data'):
                        html_body = base64.urlsafe_b64decode(part['body']['data']).decode('utf-8')
            
            return text_body, html_body
            
        except Exception as e:
            logger.error(f"Failed to extract email body: {e}")
            return None, None
    
    def _extract_attachments(self, payload: Dict[str, Any]) -> List[str]:
        """Extract attachment filenames from email payload"""
        attachments = []
        
        try:
            def extract_from_parts(parts):
                for part in parts:
                    if part.get('filename'):
                        attachments.append(part['filename'])
                    if 'parts' in part:
                        extract_from_parts(part['parts'])
            
            if 'parts' in payload:
                extract_from_parts(payload['parts'])
            
            return attachments
            
        except Exception as e:
            logger.error(f"Failed to extract attachments: {e}")
            return []

    def _should_skip_message(self, headers: Dict[str, Any]) -> bool:
        """Return True if the message should be ignored to avoid self-feedback loops"""
        try:
            subject = headers.get('Subject', '') or ''
            from_addr = headers.get('From', '') or ''
            analyzer_header = headers.get('X-Analyzer-Generated', '')
            if analyzer_header:
                return True
            if settings.notification_email and settings.notification_email.lower() in from_addr.lower():
                return True
            if subject.strip().startswith('Analysis:'):
                return True
            return False
        except Exception:
            return False
    
    def test_connection(self) -> bool:
        """Test Gmail API connection"""
        try:
            start_time = time.time()
            
            # Try to get user profile
            profile = self.service.users().getProfile(userId='me').execute()
            
            duration = time.time() - start_time
            log_performance_metric("gmail_test_connection", duration, True)
            
            logger.info(f"Gmail connection test successful for user: {profile.get('emailAddress')}")
            return True
            
        except Exception as e:
            logger.error(f"Gmail connection test failed: {e}")
            return False

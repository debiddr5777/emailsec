import pytest
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime

from src.services.gmail_service import GmailService
from src.models.email_model import EmailData

class TestGmailService:
    """Test cases for GmailService"""
    
    @pytest.fixture
    def mock_gmail_service(self):
        """Create a mock Gmail service for testing"""
        with patch('src.services.gmail_service.build') as mock_build:
            with patch('src.services.gmail_service.Credentials') as mock_credentials:
                mock_credentials.return_value.expired = False
                mock_credentials.return_value.refresh_token = "test_refresh_token"
                
                service = GmailService()
                service.service = Mock()
                yield service
    
    def test_authenticate_success(self):
        """Test successful Gmail authentication"""
        with patch('src.services.gmail_service.build') as mock_build:
            with patch('src.services.gmail_service.Credentials') as mock_credentials:
                mock_credentials.return_value.expired = False
                mock_credentials.return_value.refresh_token = "test_refresh_token"
                
                service = GmailService()
                
                assert service.service is not None
                mock_build.assert_called_once()
    
    def test_get_new_emails_success(self, mock_gmail_service):
        """Test successful email fetching"""
        # Mock Gmail API response
        mock_response = {
            'messages': [
                {'id': 'msg1'},
                {'id': 'msg2'}
            ],
            'historyId': 'history123'
        }
        
        mock_gmail_service.service.users().messages().list().execute.return_value = mock_response
        
        # Mock individual message responses
        mock_message1 = {
            'id': 'msg1',
            'payload': {
                'headers': [
                    {'name': 'Subject', 'value': 'Test Subject'},
                    {'name': 'From', 'value': 'test@example.com'},
                    {'name': 'To', 'value': 'recipient@example.com'},
                    {'name': 'Date', 'value': 'Mon, 1 Jan 2024 12:00:00 +0000'}
                ],
                'body': {
                    'data': 'VGVzdCBjb250ZW50',
                    'mimeType': 'text/plain'
                }
            }
        }
        
        mock_message2 = {
            'id': 'msg2',
            'payload': {
                'headers': [
                    {'name': 'Subject', 'value': 'Test Subject 2'},
                    {'name': 'From', 'value': 'test2@example.com'},
                    {'name': 'To', 'value': 'recipient@example.com'},
                    {'name': 'Date', 'value': 'Mon, 1 Jan 2024 12:01:00 +0000'}
                ],
                'body': {
                    'data': 'VGVzdCBjb250ZW50IDI=',
                    'mimeType': 'text/plain'
                }
            }
        }
        
        mock_gmail_service.service.users().messages().get().execute.side_effect = [
            mock_message1, mock_message2
        ]
        
        # Test email fetching
        emails = mock_gmail_service.get_new_emails(max_results=10)
        
        assert len(emails) == 2
        assert emails[0].message_id == 'msg1'
        assert emails[0].subject == 'Test Subject'
        assert emails[0].sender == 'test@example.com'
        assert emails[1].message_id == 'msg2'
        assert emails[1].subject == 'Test Subject 2'
    
    def test_get_new_emails_empty(self, mock_gmail_service):
        """Test email fetching when no new emails"""
        mock_response = {'messages': []}
        mock_gmail_service.service.users().messages().list().execute.return_value = mock_response
        
        emails = mock_gmail_service.get_new_emails(max_results=10)
        
        assert len(emails) == 0
    
    def test_get_new_emails_rate_limit(self, mock_gmail_service):
        """Test handling of Gmail API rate limits"""
        from googleapiclient.errors import HttpError
        
        # Mock rate limit error
        mock_response = Mock()
        mock_response.status = 429
        mock_error = HttpError(mock_response, b'Rate limit exceeded')
        
        mock_gmail_service.service.users().messages().list().execute.side_effect = mock_error
        
        with patch('time.sleep') as mock_sleep:
            emails = mock_gmail_service.get_new_emails(max_results=10)
            
            # Should retry after rate limit
            mock_sleep.assert_called_once_with(60)
    
    def test_parse_gmail_message_with_attachments(self, mock_gmail_service):
        """Test parsing Gmail message with attachments"""
        mock_message = {
            'id': 'msg1',
            'payload': {
                'headers': [
                    {'name': 'Subject', 'value': 'Test with Attachment'},
                    {'name': 'From', 'value': 'test@example.com'},
                    {'name': 'To', 'value': 'recipient@example.com'},
                    {'name': 'Date', 'value': 'Mon, 1 Jan 2024 12:00:00 +0000'}
                ],
                'parts': [
                    {
                        'mimeType': 'text/plain',
                        'body': {'data': 'VGVzdCBjb250ZW50'},
                        'filename': None
                    },
                    {
                        'mimeType': 'application/pdf',
                        'body': {'data': ''},
                        'filename': 'document.pdf'
                    }
                ]
            }
        }
        
        email_data = mock_gmail_service._parse_gmail_message(mock_message)
        
        assert email_data.message_id == 'msg1'
        assert email_data.subject == 'Test with Attachment'
        assert 'document.pdf' in email_data.attachments
        assert email_data.text_body == 'Test content'
    
    def test_extract_email_body_html(self, mock_gmail_service):
        """Test extracting HTML email body"""
        payload = {
            'parts': [
                {
                    'mimeType': 'text/html',
                    'body': {'data': 'PGh0bWw+PGJvZHk+VGVzdCBIVE1MPC9ib2R5PjwvaHRtbD4='}
                }
            ]
        }
        
        text_body, html_body = mock_gmail_service._extract_email_body(payload)
        
        assert text_body is None
        assert html_body == '<html><body>Test HTML</body></html>'
    
    def test_test_connection_success(self, mock_gmail_service):
        """Test successful connection test"""
        mock_profile = {'emailAddress': 'test@example.com'}
        mock_gmail_service.service.users().getProfile().execute.return_value = mock_profile
        
        result = mock_gmail_service.test_connection()
        
        assert result is True
    
    def test_test_connection_failure(self, mock_gmail_service):
        """Test failed connection test"""
        mock_gmail_service.service.users().getProfile().execute.side_effect = Exception("Connection failed")
        
        result = mock_gmail_service.test_connection()
        
        assert result is False

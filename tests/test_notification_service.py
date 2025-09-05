import pytest
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime

from src.services.notification_service import NotificationService
from src.models.email_model import EmailData, ThreatAnalysis, ThreatLevel, ThreatType, ActionRecommended

class TestNotificationService:
    """Test cases for NotificationService"""
    
    @pytest.fixture
    def mock_notification_service(self):
        """Create a mock notification service for testing"""
        with patch('src.services.notification_service.settings') as mock_settings:
            mock_settings.smtp_server = "smtp.test.com"
            mock_settings.smtp_port = 587
            mock_settings.smtp_username = "test@test.com"
            mock_settings.smtp_password = "test_password"
            mock_settings.notification_email = "alerts@test.com"
            mock_settings.high_threat_confidence_threshold = 80
            mock_settings.critical_threat_confidence_threshold = 95
            
            service = NotificationService()
            yield service
    
    @pytest.fixture
    def sample_email_data(self):
        """Create sample email data for testing"""
        return EmailData(
            message_id="test_msg_123",
            subject="Suspicious Email",
            sender="phisher@malicious.com",
            recipient="victim@company.com",
            date_received=datetime.now(),
            text_body="Click here to claim your prize: http://malicious.com",
            html_body="<html><body>Click here to claim your prize: <a href='http://malicious.com'>Claim Prize</a></body></html>",
            headers={
                'From': 'phisher@malicious.com',
                'To': 'victim@company.com',
                'Subject': 'Suspicious Email'
            },
            attachments=[]
        )
    
    @pytest.fixture
    def high_threat_analysis(self):
        """Create high threat analysis for testing"""
        return ThreatAnalysis(
            message_id="test_msg_123",
            threat_level=ThreatLevel.HIGH,
            threat_types=[ThreatType.PHISHING, ThreatType.SUSPICIOUS_LINKS],
            confidence=85,
            explanation="This email contains suspicious links and phishing indicators.",
            action_recommended=ActionRecommended.QUARANTINE
        )
    
    @pytest.fixture
    def critical_threat_analysis(self):
        """Create critical threat analysis for testing"""
        return ThreatAnalysis(
            message_id="test_msg_123",
            threat_level=ThreatLevel.CRITICAL,
            threat_types=[ThreatType.MALWARE, ThreatType.PHISHING],
            confidence=95,
            explanation="Critical malware threat detected with high confidence.",
            action_recommended=ActionRecommended.BLOCK
        )
    
    def test_should_send_notification_high_threat_above_threshold(self, mock_notification_service, high_threat_analysis):
        """Test notification should be sent for high threat above threshold"""
        result = mock_notification_service.should_send_notification(high_threat_analysis)
        assert result is True
    
    def test_should_send_notification_high_threat_below_threshold(self, mock_notification_service):
        """Test notification should not be sent for high threat below threshold"""
        low_confidence_analysis = ThreatAnalysis(
            message_id="test_msg_123",
            threat_level=ThreatLevel.HIGH,
            threat_types=[ThreatType.PHISHING],
            confidence=75,  # Below 80 threshold
            explanation="Test explanation",
            action_recommended=ActionRecommended.QUARANTINE
        )
        
        result = mock_notification_service.should_send_notification(low_confidence_analysis)
        assert result is False
    
    def test_should_send_notification_critical_threat_above_threshold(self, mock_notification_service, critical_threat_analysis):
        """Test notification should be sent for critical threat above threshold"""
        result = mock_notification_service.should_send_notification(critical_threat_analysis)
        assert result is True
    
    def test_should_send_notification_critical_threat_below_threshold(self, mock_notification_service):
        """Test notification should not be sent for critical threat below threshold"""
        low_confidence_analysis = ThreatAnalysis(
            message_id="test_msg_123",
            threat_level=ThreatLevel.CRITICAL,
            threat_types=[ThreatType.MALWARE],
            confidence=90,  # Below 95 threshold
            explanation="Test explanation",
            action_recommended=ActionRecommended.BLOCK
        )
        
        result = mock_notification_service.should_send_notification(low_confidence_analysis)
        assert result is False
    
    def test_should_send_notification_low_threat(self, mock_notification_service):
        """Test notification should not be sent for low threat"""
        low_threat_analysis = ThreatAnalysis(
            message_id="test_msg_123",
            threat_level=ThreatLevel.LOW,
            threat_types=[ThreatType.SPAM],
            confidence=30,
            explanation="Low-level spam detected.",
            action_recommended=ActionRecommended.ALLOW
        )
        
        result = mock_notification_service.should_send_notification(low_threat_analysis)
        assert result is False
    
    @patch('src.services.notification_service.smtplib.SMTP')
    def test_send_threat_alert_success(self, mock_smtp, mock_notification_service, sample_email_data, high_threat_analysis):
        """Test successful threat alert sending"""
        # Mock SMTP connection
        mock_smtp_instance = Mock()
        mock_smtp.return_value.__enter__.return_value = mock_smtp_instance
        
        result = mock_notification_service.send_threat_alert(sample_email_data, high_threat_analysis)
        
        assert result is True
        mock_smtp_instance.starttls.assert_called_once()
        mock_smtp_instance.login.assert_called_once_with("test@test.com", "test_password")
        mock_smtp_instance.send_message.assert_called_once()
    
    @patch('src.services.notification_service.smtplib.SMTP')
    def test_send_threat_alert_smtp_authentication_error(self, mock_smtp, mock_notification_service, sample_email_data, high_threat_analysis):
        """Test handling of SMTP authentication error"""
        import smtplib
        
        # Mock SMTP authentication error
        mock_smtp_instance = Mock()
        mock_smtp_instance.starttls.side_effect = smtplib.SMTPAuthenticationError(535, "Authentication failed")
        mock_smtp.return_value.__enter__.return_value = mock_smtp_instance
        
        result = mock_notification_service.send_threat_alert(sample_email_data, high_threat_analysis)
        
        assert result is False
    
    @patch('src.services.notification_service.smtplib.SMTP')
    def test_send_threat_alert_smtp_error(self, mock_smtp, mock_notification_service, sample_email_data, high_threat_analysis):
        """Test handling of general SMTP error"""
        import smtplib
        
        # Mock SMTP error
        mock_smtp_instance = Mock()
        mock_smtp_instance.starttls.side_effect = smtplib.SMTPException("SMTP error")
        mock_smtp.return_value.__enter__.return_value = mock_smtp_instance
        
        result = mock_notification_service.send_threat_alert(sample_email_data, high_threat_analysis)
        
        assert result is False
    
    def test_create_alert_message(self, mock_notification_service, sample_email_data, high_threat_analysis):
        """Test alert message creation"""
        msg = mock_notification_service._create_alert_message(sample_email_data, high_threat_analysis)
        
        assert msg['Subject'] == "🚨 SECURITY ALERT: HIGH Threat Detected"
        assert msg['From'] == "test@test.com"
        assert msg['To'] == "alerts@test.com"
        assert msg.get_content_type() == "multipart/alternative"
    
    def test_create_html_alert_content(self, mock_notification_service, sample_email_data, high_threat_analysis):
        """Test HTML alert content creation"""
        html_content = mock_notification_service._create_html_alert_content(sample_email_data, high_threat_analysis)
        
        assert "🚨 Email Security Threat Detected" in html_content
        assert "HIGH THREAT" in html_content
        assert "85%" in html_content
        assert "phishing" in html_content.lower()
        assert "suspicious_links" in html_content.lower()
        assert "QUARANTINE" in html_content
        assert "Suspicious Email" in html_content
        assert "phisher@malicious.com" in html_content
    
    def test_get_threat_color(self, mock_notification_service):
        """Test threat color mapping"""
        colors = {
            ThreatLevel.LOW: mock_notification_service._get_threat_color(ThreatLevel.LOW),
            ThreatLevel.MEDIUM: mock_notification_service._get_threat_color(ThreatLevel.MEDIUM),
            ThreatLevel.HIGH: mock_notification_service._get_threat_color(ThreatLevel.HIGH),
            ThreatLevel.CRITICAL: mock_notification_service._get_threat_color(ThreatLevel.CRITICAL)
        }
        
        assert colors[ThreatLevel.LOW] == "#28a745"  # Green
        assert colors[ThreatLevel.MEDIUM] == "#ffc107"  # Yellow
        assert colors[ThreatLevel.HIGH] == "#fd7e14"  # Orange
        assert colors[ThreatLevel.CRITICAL] == "#dc3545"  # Red
    
    def test_get_alert_level(self, mock_notification_service, high_threat_analysis, critical_threat_analysis):
        """Test alert level determination"""
        high_level = mock_notification_service._get_alert_level(high_threat_analysis)
        critical_level = mock_notification_service._get_alert_level(critical_threat_analysis)
        
        assert high_level == "HIGH PRIORITY"
        assert critical_level == "CRITICAL ALERT"
    
    def test_create_threat_type_badges(self, mock_notification_service):
        """Test threat type badge creation"""
        threat_types = [ThreatType.PHISHING, ThreatType.MALWARE, ThreatType.SPAM]
        badges_html = mock_notification_service._create_threat_type_badges(threat_types)
        
        assert "phishing" in badges_html.lower()
        assert "malware" in badges_html.lower()
        assert "spam" in badges_html.lower()
        assert "background-color:" in badges_html
    
    def test_create_email_preview_section(self, mock_notification_service, sample_email_data):
        """Test email preview section creation"""
        preview_html = mock_notification_service._create_email_preview_section(sample_email_data)
        
        assert "Email Content Preview" in preview_html
        assert "malicious.com" in preview_html
        assert "&lt;" in preview_html  # HTML entities should be escaped
    
    def test_create_email_preview_section_long_content(self, mock_notification_service):
        """Test email preview with long content truncation"""
        long_content = "A" * 1000  # Very long content
        email_data = EmailData(
            message_id="test_msg_123",
            subject="Test",
            sender="test@example.com",
            recipient="recipient@example.com",
            date_received=datetime.now(),
            text_body=long_content,
            headers={},
            attachments=[]
        )
        
        preview_html = mock_notification_service._create_email_preview_section(email_data)
        
        # Should be truncated to 500 characters + "..."
        assert len(preview_html) < 1000
        assert "..." in preview_html
    
    @patch('src.services.notification_service.smtplib.SMTP')
    def test_test_connection_success(self, mock_smtp, mock_notification_service):
        """Test successful SMTP connection test"""
        mock_smtp_instance = Mock()
        mock_smtp.return_value.__enter__.return_value = mock_smtp_instance
        
        result = mock_notification_service.test_connection()
        
        assert result is True
        mock_smtp_instance.starttls.assert_called_once()
        mock_smtp_instance.login.assert_called_once()
    
    @patch('src.services.notification_service.smtplib.SMTP')
    def test_test_connection_failure(self, mock_smtp, mock_notification_service):
        """Test failed SMTP connection test"""
        mock_smtp.side_effect = Exception("Connection failed")
        
        result = mock_notification_service.test_connection()
        
        assert result is False

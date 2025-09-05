import pytest
import json
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime

from src.services.ai_analyzer import AIAnalyzer
from src.models.email_model import EmailData, ThreatAnalysis, ThreatLevel, ThreatType, ActionRecommended

class TestAIAnalyzer:
    """Test cases for AIAnalyzer"""
    
    @pytest.fixture
    def mock_ai_analyzer(self):
        """Create a mock AI analyzer for testing"""
        with patch('src.services.ai_analyzer.genai') as mock_genai:
            mock_model = Mock()
            mock_genai.GenerativeModel.return_value = mock_model
            mock_genai.configure.return_value = None
            
            analyzer = AIAnalyzer()
            analyzer.model = mock_model
            yield analyzer
    
    @pytest.fixture
    def sample_email_data(self):
        """Create sample email data for testing"""
        return EmailData(
            message_id="test_msg_123",
            subject="Test Email Subject",
            sender="test@example.com",
            recipient="recipient@example.com",
            date_received=datetime.now(),
            text_body="This is a test email content with suspicious links.",
            html_body="<html><body>This is a test email content with suspicious links.</body></html>",
            headers={
                'From': 'test@example.com',
                'To': 'recipient@example.com',
                'Subject': 'Test Email Subject',
                'Reply-To': 'reply@example.com'
            },
            attachments=[]
        )
    
    def test_initialize_ai_success(self):
        """Test successful AI initialization"""
        with patch('src.services.ai_analyzer.genai') as mock_genai:
            mock_model = Mock()
            mock_genai.GenerativeModel.return_value = mock_model
            mock_genai.configure.return_value = None
            
            analyzer = AIAnalyzer()
            
            assert analyzer.model is not None
            mock_genai.configure.assert_called_once()
            mock_genai.GenerativeModel.assert_called_once()
    
    def test_analyze_email_success(self, mock_ai_analyzer, sample_email_data):
        """Test successful email analysis"""
        # Mock AI response
        mock_response = Mock()
        mock_response.text = json.dumps({
            "threat_level": "HIGH",
            "threat_types": ["phishing", "suspicious_links"],
            "confidence": 85,
            "explanation": "This email contains suspicious links and phishing indicators.",
            "action_recommended": "QUARANTINE"
        })
        
        mock_ai_analyzer.model.generate_content.return_value = mock_response
        
        # Test analysis
        result = mock_ai_analyzer.analyze_email(sample_email_data)
        
        assert result is not None
        assert result.message_id == "test_msg_123"
        assert result.threat_level == ThreatLevel.HIGH
        assert ThreatType.PHISHING in result.threat_types
        assert ThreatType.SUSPICIOUS_LINKS in result.threat_types
        assert result.confidence == 85
        assert result.action_recommended == ActionRecommended.QUARANTINE
        assert "suspicious links" in result.explanation.lower()
    
    def test_analyze_email_critical_threat(self, mock_ai_analyzer, sample_email_data):
        """Test analysis of critical threat email"""
        mock_response = Mock()
        mock_response.text = json.dumps({
            "threat_level": "CRITICAL",
            "threat_types": ["malware", "phishing"],
            "confidence": 95,
            "explanation": "Critical malware threat detected with high confidence.",
            "action_recommended": "BLOCK"
        })
        
        mock_ai_analyzer.model.generate_content.return_value = mock_response
        
        result = mock_ai_analyzer.analyze_email(sample_email_data)
        
        assert result.threat_level == ThreatLevel.CRITICAL
        assert result.confidence == 95
        assert result.action_recommended == ActionRecommended.BLOCK
        assert ThreatType.MALWARE in result.threat_types
    
    def test_analyze_email_low_threat(self, mock_ai_analyzer, sample_email_data):
        """Test analysis of low threat email"""
        mock_response = Mock()
        mock_response.text = json.dumps({
            "threat_level": "LOW",
            "threat_types": ["spam"],
            "confidence": 30,
            "explanation": "Low-level spam detected.",
            "action_recommended": "ALLOW"
        })
        
        mock_ai_analyzer.model.generate_content.return_value = mock_response
        
        result = mock_ai_analyzer.analyze_email(sample_email_data)
        
        assert result.threat_level == ThreatLevel.LOW
        assert result.confidence == 30
        assert result.action_recommended == ActionRecommended.ALLOW
        assert ThreatType.SPAM in result.threat_types
    
    def test_analyze_email_invalid_json_response(self, mock_ai_analyzer, sample_email_data):
        """Test handling of invalid JSON response from AI"""
        mock_response = Mock()
        mock_response.text = "This is not valid JSON"
        
        mock_ai_analyzer.model.generate_content.return_value = mock_response
        
        result = mock_ai_analyzer.analyze_email(sample_email_data)
        
        # Should create fallback analysis
        assert result is not None
        assert result.threat_level == ThreatLevel.MEDIUM
        assert result.confidence == 50
        assert result.action_recommended == ActionRecommended.QUARANTINE
        assert "fallback" in result.explanation.lower()
    
    def test_analyze_email_missing_fields(self, mock_ai_analyzer, sample_email_data):
        """Test handling of AI response with missing fields"""
        mock_response = Mock()
        mock_response.text = json.dumps({
            "threat_level": "HIGH",
            "confidence": 80
            # Missing threat_types, explanation, action_recommended
        })
        
        mock_ai_analyzer.model.generate_content.return_value = mock_response
        
        result = mock_ai_analyzer.analyze_email(sample_email_data)
        
        # Should create fallback analysis
        assert result is not None
        assert result.threat_level == ThreatLevel.MEDIUM
        assert "fallback" in result.explanation.lower()
    
    def test_analyze_email_invalid_enum_values(self, mock_ai_analyzer, sample_email_data):
        """Test handling of invalid enum values in AI response"""
        mock_response = Mock()
        mock_response.text = json.dumps({
            "threat_level": "INVALID_LEVEL",
            "threat_types": ["invalid_type"],
            "confidence": 80,
            "explanation": "Test explanation",
            "action_recommended": "INVALID_ACTION"
        })
        
        mock_ai_analyzer.model.generate_content.return_value = mock_response
        
        result = mock_ai_analyzer.analyze_email(sample_email_data)
        
        # Should create fallback analysis
        assert result is not None
        assert result.threat_level == ThreatLevel.MEDIUM
        assert "fallback" in result.explanation.lower()
    
    def test_prepare_email_content(self, mock_ai_analyzer, sample_email_data):
        """Test email content preparation for AI analysis"""
        content = mock_ai_analyzer._prepare_email_content(sample_email_data)
        
        assert content['subject'] == "Test Email Subject"
        assert content['sender'] == "test@example.com"
        assert content['recipient'] == "recipient@example.com"
        assert "suspicious links" in content['text_content']
        assert len(content['headers']) > 0
        assert content['attachments'] == []
    
    def test_prepare_email_content_truncation(self, mock_ai_analyzer):
        """Test content truncation for long emails"""
        long_content = "A" * 3000  # Very long content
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
        
        content = mock_ai_analyzer._prepare_email_content(email_data)
        
        assert len(content['text_content']) <= 2000 + 3  # +3 for "..."
        assert content['text_content'].endswith("...")
    
    def test_clean_content(self, mock_ai_analyzer):
        """Test content cleaning functionality"""
        dirty_content = "  This   has   extra   spaces   and   <html>tags</html>  "
        cleaned = mock_ai_analyzer._clean_content(dirty_content)
        
        assert cleaned == "This has extra spaces and tags"
    
    def test_extract_text_from_html(self, mock_ai_analyzer):
        """Test HTML to text extraction"""
        html_content = "<html><body><p>This is <strong>bold</strong> text</p></body></html>"
        text = mock_ai_analyzer._extract_text_from_html(html_content)
        
        assert "This is bold text" in text
        assert "<html>" not in text
        assert "<strong>" not in text
    
    def test_create_analysis_prompt(self, mock_ai_analyzer, sample_email_data):
        """Test AI prompt creation"""
        content = mock_ai_analyzer._prepare_email_content(sample_email_data)
        prompt = mock_ai_analyzer._create_analysis_prompt(content)
        
        assert "EMAIL TO ANALYZE:" in prompt
        assert "Test Email Subject" in prompt
        assert "test@example.com" in prompt
        assert "ANALYSIS REQUIREMENTS:" in prompt
        assert "RESPONSE FORMAT" in prompt
        assert "JSON" in prompt
    
    def test_test_connection_success(self, mock_ai_analyzer):
        """Test successful AI connection test"""
        mock_response = Mock()
        mock_response.text = "OK"
        mock_ai_analyzer.model.generate_content.return_value = mock_response
        
        result = mock_ai_analyzer.test_connection()
        
        assert result is True
    
    def test_test_connection_failure(self, mock_ai_analyzer):
        """Test failed AI connection test"""
        mock_ai_analyzer.model.generate_content.side_effect = Exception("API Error")
        
        result = mock_ai_analyzer.test_connection()
        
        assert result is False

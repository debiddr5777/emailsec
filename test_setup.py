#!/usr/bin/env python3
"""
Test script to verify Email Security Analyzer setup
"""

import sys
import os

# Add src directory to Python path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

def test_imports():
    """Test that all modules can be imported successfully"""
    try:
        print("Testing imports...")
        
        # Test configuration
        from src.config.settings import settings
        print("✓ Settings imported successfully")
        
        # Test models
        from src.models.email_model import EmailData, ThreatAnalysis, ThreatLevel, ThreatType, ActionRecommended
        print("✓ Email models imported successfully")
        
        # Test database
        from src.database.connection import db_manager
        print("✓ Database manager imported successfully")
        
        # Test services
        from src.services.gmail_service import GmailService
        from src.services.ai_analyzer import AIAnalyzer
        from src.services.notification_service import NotificationService
        print("✓ Services imported successfully")
        
        # Test utils
        from src.utils.logger import setup_logging
        print("✓ Logger imported successfully")
        
        # Test main application
        from src.main import EmailSecurityAnalyzer
        print("✓ Main application imported successfully")
        
        print("\n🎉 All imports successful! Application structure is correct.")
        return True
        
    except ImportError as e:
        print(f"❌ Import error: {e}")
        return False
    except Exception as e:
        print(f"❌ Unexpected error: {e}")
        return False

def test_data_models():
    """Test data model creation and validation"""
    try:
        print("\nTesting data models...")
        
        from src.models.email_model import EmailData, ThreatAnalysis, ThreatLevel, ThreatType, ActionRecommended
        from datetime import datetime
        
        # Test EmailData creation
        email_data = EmailData(
            message_id="test_123",
            subject="Test Email",
            sender="test@example.com",
            recipient="recipient@example.com",
            date_received=datetime.now(),
            text_body="Test content",
            headers={"From": "test@example.com"},
            attachments=[]
        )
        print("✓ EmailData model created successfully")
        
        # Test ThreatAnalysis creation
        threat_analysis = ThreatAnalysis(
            message_id="test_123",
            threat_level=ThreatLevel.HIGH,
            threat_types=[ThreatType.PHISHING],
            confidence=85,
            explanation="Test threat analysis",
            action_recommended=ActionRecommended.QUARANTINE
        )
        print("✓ ThreatAnalysis model created successfully")
        
        print("🎉 Data models working correctly!")
        return True
        
    except Exception as e:
        print(f"❌ Data model error: {e}")
        return False

def test_configuration():
    """Test configuration loading"""
    try:
        print("\nTesting configuration...")
        
        from src.config.settings import settings
        
        # Test that settings object exists
        assert hasattr(settings, 'poll_interval_minutes')
        assert hasattr(settings, 'high_threat_confidence_threshold')
        assert hasattr(settings, 'critical_threat_confidence_threshold')
        
        print("✓ Configuration structure is correct")
        print(f"  - Poll interval: {settings.poll_interval_minutes} minutes")
        print(f"  - High threat threshold: {settings.high_threat_confidence_threshold}%")
        print(f"  - Critical threat threshold: {settings.critical_threat_confidence_threshold}%")
        
        print("🎉 Configuration working correctly!")
        return True
        
    except Exception as e:
        print(f"❌ Configuration error: {e}")
        return False

def main():
    """Run all tests"""
    print("🧪 Email Security Analyzer - Setup Test")
    print("=" * 50)
    
    tests = [
        test_imports,
        test_data_models,
        test_configuration
    ]
    
    passed = 0
    total = len(tests)
    
    for test in tests:
        if test():
            passed += 1
    
    print("\n" + "=" * 50)
    print(f"📊 Test Results: {passed}/{total} tests passed")
    
    if passed == total:
        print("🎉 All tests passed! Application is ready to use.")
        print("\nNext steps:")
        print("1. Copy env.example to .env and configure your settings")
        print("2. Set up Gmail API credentials")
        print("3. Set up Google Gemini AI API key")
        print("4. Configure SMTP settings for notifications")
        print("5. Run: python run.py")
    else:
        print("❌ Some tests failed. Please check the errors above.")
        sys.exit(1)

if __name__ == "__main__":
    main()

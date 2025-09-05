import os
from typing import List
from pydantic_settings import BaseSettings
from pydantic import Field
from dotenv import load_dotenv

load_dotenv()

class Settings(BaseSettings):
    # Gmail API Configuration
    gmail_client_id: str = Field(..., env="GMAIL_CLIENT_ID")
    gmail_client_secret: str = Field(..., env="GMAIL_CLIENT_SECRET")
    gmail_refresh_token: str = Field(..., env="GMAIL_REFRESH_TOKEN")
    gmail_access_token: str = Field(..., env="GMAIL_ACCESS_TOKEN")
    gmail_token_file: str = Field("tokens/gmail_token.json", env="GMAIL_TOKEN_FILE")
    gmail_client_secrets_file: str = Field("credentials/client_secrets.json", env="GMAIL_CLIENT_SECRETS_FILE")
    
    # Google Gemini AI Configuration
    google_gemini_api_key: str = Field(..., env="GOOGLE_GEMINI_API_KEY")
    
    # Email Notification Configuration
    notification_email: str = Field(..., env="NOTIFICATION_EMAIL")
    smtp_username: str = Field(..., env="SMTP_USERNAME")
    smtp_password: str = Field(..., env="SMTP_PASSWORD")
    smtp_server: str = Field(..., env="SMTP_SERVER")
    smtp_port: int = Field(587, env="SMTP_PORT")
    
    # Application Configuration
    poll_interval_minutes: int = Field(1, env="POLL_INTERVAL_MINUTES")
    poll_interval_seconds: int = Field(5, env="POLL_INTERVAL_SECONDS")
    high_threat_confidence_threshold: int = Field(80, env="HIGH_THREAT_CONFIDENCE_THRESHOLD")
    critical_threat_confidence_threshold: int = Field(95, env="CRITICAL_THREAT_CONFIDENCE_THRESHOLD")
    
    # Database Configuration
    database_url: str = Field("sqlite:///email_security_analyzer.db", env="DATABASE_URL")
    
    # Logging Configuration
    log_level: str = Field("INFO", env="LOG_LEVEL")
    log_file: str = Field("logs/email_analyzer.log", env="LOG_FILE")
    log_rotation: str = Field("1 day", env="LOG_ROTATION")
    log_retention: str = Field("30 days", env="LOG_RETENTION")
    
    # AI Analysis Configuration
    max_content_length: int = Field(2000, env="MAX_CONTENT_LENGTH")
    ai_model: str = Field("gemini-2.0-flash-exp", env="AI_MODEL")
    
    # VirusTotal
    virustotal_api_key: str | None = Field(None, env="VIRUSTOTAL_API_KEY")
    
    class Config:
        env_file = ".env"
        case_sensitive = False

# Global settings instance
settings = Settings()

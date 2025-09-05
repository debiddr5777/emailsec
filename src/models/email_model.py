from datetime import datetime
from typing import List, Optional, Dict, Any
from enum import Enum
from pydantic import BaseModel, Field, validator
import json

from src.models.image_model import ImageAnalysisResult

class ThreatLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class ThreatType(str, Enum):
    PHISHING = "phishing"
    MALWARE = "malware"
    SPAM = "spam"
    SOCIAL_ENGINEERING = "social_engineering"
    SUSPICIOUS_LINKS = "suspicious_links"
    DATA_EXFILTRATION = "data_exfiltration"

class ActionRecommended(str, Enum):
    ALLOW = "ALLOW"
    QUARANTINE = "QUARANTINE"
    BLOCK = "BLOCK"

class EmailData(BaseModel):
    message_id: str = Field(..., description="Unique Gmail message ID")
    thread_id: Optional[str] = Field(None, description="Gmail thread ID")
    subject: str = Field(..., description="Email subject line")
    sender: str = Field(..., description="Email sender address")
    recipient: str = Field(..., description="Email recipient address")
    date_received: datetime = Field(..., description="Email received timestamp")
    text_body: Optional[str] = Field(None, description="Plain text email body")
    html_body: Optional[str] = Field(None, description="HTML email body")
    headers: Dict[str, str] = Field(default_factory=dict, description="Email headers")
    attachments: List[str] = Field(default_factory=list, description="List of attachment filenames")
    processed_at: Optional[datetime] = Field(None, description="When email was processed")
    
    @validator('headers', pre=True)
    def parse_headers(cls, v):
        if isinstance(v, str):
            try:
                return json.loads(v)
            except json.JSONDecodeError:
                return {}
        return v or {}
    
    @validator('attachments', pre=True)
    def parse_attachments(cls, v):
        if isinstance(v, str):
            try:
                return json.loads(v)
            except json.JSONDecodeError:
                return []
        return v or []

class ThreatAnalysis(BaseModel):
    message_id: str = Field(..., description="Associated email message ID")
    threat_level: ThreatLevel = Field(..., description="Overall threat level assessment")
    threat_types: List[ThreatType] = Field(..., description="List of detected threat types")
    confidence: int = Field(..., ge=0, le=100, description="Confidence score 0-100")
    explanation: str = Field(..., description="Detailed threat analysis explanation")
    action_recommended: ActionRecommended = Field(..., description="Recommended action")
    image_analysis: Optional[ImageAnalysisResult] = Field(None, description="Image analysis results if images were found")
    analysis_timestamp: datetime = Field(default_factory=datetime.now, description="When analysis was performed")
    
    @validator('threat_types', pre=True)
    def parse_threat_types(cls, v):
        if isinstance(v, str):
            try:
                return json.loads(v)
            except json.JSONDecodeError:
                return []
        return v or []
    
    @validator('confidence')
    def validate_confidence(cls, v):
        if not 0 <= v <= 100:
            raise ValueError('Confidence must be between 0 and 100')
        return v

class EmailAnalysisResult(BaseModel):
    email: EmailData
    threat_analysis: Optional[ThreatAnalysis] = None
    processing_error: Optional[str] = None
    processing_time: Optional[float] = None

class NotificationData(BaseModel):
    email_data: EmailData
    threat_analysis: ThreatAnalysis
    alert_level: str = Field(..., description="Alert level for notification")
    notification_sent: bool = Field(False, description="Whether notification was sent")
    notification_timestamp: Optional[datetime] = Field(None, description="When notification was sent")

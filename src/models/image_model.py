from datetime import datetime
from typing import List, Optional, Dict, Any
from enum import Enum
from pydantic import BaseModel, Field, validator
import json

class ImageSecurityLevel(str, Enum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    UNKNOWN = "UNKNOWN"

class ImageContentType(str, Enum):
    LOGO = "logo"
    SCREENSHOT = "screenshot"
    PHOTO = "photo"
    DOCUMENT = "document"
    QR_CODE = "qr_code"
    BARCODE = "barcode"
    UNKNOWN = "unknown"

class VLMResult(BaseModel):
    """Vision Language Model analysis result"""
    content_description: str = Field(..., description="AI description of image content")
    detected_objects: List[str] = Field(default_factory=list, description="Objects detected in image")
    detected_text: List[str] = Field(default_factory=list, description="Text extracted from image")
    suspicious_indicators: List[str] = Field(default_factory=list, description="Suspicious elements detected")
    content_type: ImageContentType = Field(ImageContentType.UNKNOWN, description="Type of content")
    confidence: float = Field(..., ge=0, le=1, description="Confidence score")
    security_assessment: str = Field(..., description="Security assessment summary")

class ExifResult(BaseModel):
    """ExifTool metadata analysis result"""
    camera_make: Optional[str] = Field(None, description="Camera manufacturer")
    camera_model: Optional[str] = Field(None, description="Camera model")
    software_used: Optional[str] = Field(None, description="Software used to create/edit")
    creation_date: Optional[datetime] = Field(None, description="Image creation date")
    modification_date: Optional[datetime] = Field(None, description="Last modification date")
    gps_coordinates: Optional[Dict[str, float]] = Field(None, description="GPS coordinates if present")
    suspicious_metadata: List[str] = Field(default_factory=list, description="Suspicious metadata patterns")
    metadata_flags: List[str] = Field(default_factory=list, description="Security-relevant metadata flags")

class HashResult(BaseModel):
    """Image hash analysis result"""
    perceptual_hash: str = Field(..., description="Perceptual hash of image")
    average_hash: str = Field(..., description="Average hash of image")
    difference_hash: str = Field(..., description="Difference hash of image")
    hash_matches: List[str] = Field(default_factory=list, description="Known hash matches")
    manipulation_detected: bool = Field(False, description="Image manipulation indicators")
    steganography_indicators: List[str] = Field(default_factory=list, description="Steganography detection")

class ImageAnalysis(BaseModel):
    """Complete image analysis result"""
    filename: str = Field(..., description="Image filename")
    file_size: int = Field(..., description="File size in bytes")
    mime_type: str = Field(..., description="MIME type")
    content_analysis: VLMResult = Field(..., description="VLM content analysis")
    metadata_analysis: ExifResult = Field(..., description="ExifTool metadata analysis")
    hash_analysis: HashResult = Field(..., description="Image hash analysis")
    security_level: ImageSecurityLevel = Field(..., description="Overall security assessment")
    security_flags: List[str] = Field(default_factory=list, description="Security flags raised")
    confidence: float = Field(..., ge=0, le=1, description="Overall confidence score")
    analysis_timestamp: datetime = Field(default_factory=datetime.now, description="When analysis was performed")
    
    @validator('security_flags', pre=True)
    def parse_security_flags(cls, v):
        if isinstance(v, str):
            try:
                return json.loads(v)
            except json.JSONDecodeError:
                return []
        return v or []

class ImageAnalysisResult(BaseModel):
    """Container for multiple image analysis results"""
    images: List[ImageAnalysis] = Field(default_factory=list, description="List of analyzed images")
    total_images: int = Field(0, description="Total number of images processed")
    suspicious_count: int = Field(0, description="Number of suspicious images")
    malicious_count: int = Field(0, description="Number of malicious images")
    processing_time: float = Field(0.0, description="Total processing time in seconds")

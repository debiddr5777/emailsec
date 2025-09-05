import os
import base64
import time
from typing import List, Dict, Any, Optional
from loguru import logger

import google.generativeai as genai
from src.config.settings import settings
from src.models.image_model import VLMResult, ImageContentType
from src.utils.logger import log_performance_metric

class VLMAnalyzer:
    """Service for analyzing images using Vision Language Model (Gemini)"""
    
    def __init__(self):
        self.model = None
        self._initialize_model()
    
    def _initialize_model(self):
        """Initialize the Gemini Vision model"""
        try:
            genai.configure(api_key=settings.google_gemini_api_key)
            self.model = genai.GenerativeModel('gemini-2.0-flash-exp')
            logger.info("VLM model initialized successfully")
        except Exception as e:
            logger.error(f"Failed to initialize VLM model: {e}")
            self.model = None
    
    def analyze_image_content(self, image_path: str) -> VLMResult:
        """Analyze image content using Vision Language Model"""
        try:
            start_time = time.time()
            
            if not self.model:
                return self._create_empty_result("VLM model not available")
            
            # Load and encode image
            image_data = self._load_image(image_path)
            if not image_data:
                return self._create_empty_result("Failed to load image")
            
            # Create analysis prompt
            prompt = self._create_analysis_prompt()
            
            # Analyze image with VLM
            response = self._analyze_with_vlm(image_data, prompt)
            if not response:
                return self._create_empty_result("VLM analysis failed")
            
            # Parse and structure the response
            result = self._parse_vlm_response(response, image_path)
            
            duration = time.time() - start_time
            log_performance_metric("vlm_analysis", duration, True, filename=os.path.basename(image_path))
            
            return result
            
        except Exception as e:
            logger.error(f"Failed to analyze image content for {image_path}: {e}")
            return self._create_empty_result(f"Analysis error: {str(e)}")
    
    def _load_image(self, image_path: str) -> Optional[bytes]:
        """Load and encode image for VLM analysis"""
        try:
            with open(image_path, 'rb') as f:
                image_data = f.read()
            
            # Check file size limit (10MB)
            if len(image_data) > 10 * 1024 * 1024:
                logger.warning(f"Image {image_path} too large ({len(image_data)} bytes)")
                return None
            
            return image_data
            
        except Exception as e:
            logger.error(f"Failed to load image {image_path}: {e}")
            return None
    
    def _create_analysis_prompt(self) -> str:
        """Create comprehensive analysis prompt for VLM"""
        return """
        Analyze this image for security threats and suspicious content. Provide a detailed analysis in the following JSON format:

        {
            "content_description": "Brief description of what the image shows",
            "detected_objects": ["list", "of", "objects", "detected"],
            "detected_text": ["any", "text", "found", "in", "image"],
            "suspicious_indicators": ["list", "of", "suspicious", "elements"],
            "content_type": "logo|screenshot|photo|document|qr_code|barcode|unknown",
            "confidence": 0.95,
            "security_assessment": "Brief security assessment"
        }

        Focus on detecting:
        1. Phishing indicators (fake logos, urgency, threats)
        2. Malicious content (inappropriate material, violence)
        3. Suspicious text (URLs, phone numbers, personal info)
        4. QR codes or barcodes (potential malicious links)
        5. Screenshots of fake websites or apps
        6. Document images (invoices, forms, certificates)
        7. Brand impersonation attempts

        Be thorough but concise. If no suspicious content is found, indicate "SAFE" in security_assessment.
        """
    
    def _analyze_with_vlm(self, image_data: bytes, prompt: str) -> Optional[str]:
        """Analyze image using VLM with retry logic"""
        max_retries = 3
        retry_delay = 2
        
        for attempt in range(max_retries):
            try:
                # Create image part for Gemini
                image_part = {
                    "mime_type": "image/jpeg",  # Will be auto-detected
                    "data": base64.b64encode(image_data).decode('utf-8')
                }
                
                # Generate response
                response = self.model.generate_content([prompt, image_part])
                
                if response and response.text:
                    return response.text
                
                logger.warning(f"VLM returned empty response (attempt {attempt + 1})")
                
            except Exception as e:
                logger.warning(f"VLM analysis failed (attempt {attempt + 1}): {e}")
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    retry_delay *= 2  # Exponential backoff
        
        return None
    
    def _parse_vlm_response(self, response: str, image_path: str) -> VLMResult:
        """Parse VLM response and extract structured data"""
        try:
            # Try to extract JSON from response
            json_start = response.find('{')
            json_end = response.rfind('}') + 1
            
            if json_start != -1 and json_end > json_start:
                json_str = response[json_start:json_end]
                import json
                data = json.loads(json_str)
                
                # Extract data with defaults
                content_description = data.get('content_description', 'Unable to describe content')
                detected_objects = data.get('detected_objects', [])
                detected_text = data.get('detected_text', [])
                suspicious_indicators = data.get('suspicious_indicators', [])
                content_type_str = data.get('content_type', 'unknown')
                confidence = data.get('confidence', 0.5)
                security_assessment = data.get('security_assessment', 'Analysis incomplete')
                
                # Map content type
                content_type = self._map_content_type(content_type_str)
                
                return VLMResult(
                    content_description=content_description,
                    detected_objects=detected_objects,
                    detected_text=detected_text,
                    suspicious_indicators=suspicious_indicators,
                    content_type=content_type,
                    confidence=confidence,
                    security_assessment=security_assessment
                )
            
            # Fallback: parse unstructured response
            return self._parse_unstructured_response(response, image_path)
            
        except Exception as e:
            logger.warning(f"Failed to parse VLM response: {e}")
            return self._parse_unstructured_response(response, image_path)
    
    def _parse_unstructured_response(self, response: str, image_path: str) -> VLMResult:
        """Parse unstructured VLM response as fallback"""
        try:
            # Extract basic information from response
            content_description = response[:200] + "..." if len(response) > 200 else response
            
            # Look for suspicious keywords
            suspicious_keywords = [
                'phishing', 'fake', 'scam', 'urgent', 'threat', 'malicious',
                'suspicious', 'dangerous', 'inappropriate', 'violence',
                'qr code', 'barcode', 'screenshot', 'logo', 'document'
            ]
            
            suspicious_indicators = []
            detected_objects = []
            detected_text = []
            
            response_lower = response.lower()
            for keyword in suspicious_keywords:
                if keyword in response_lower:
                    suspicious_indicators.append(f"Contains '{keyword}'")
            
            # Determine content type from response
            content_type = ImageContentType.UNKNOWN
            if 'logo' in response_lower:
                content_type = ImageContentType.LOGO
            elif 'screenshot' in response_lower:
                content_type = ImageContentType.SCREENSHOT
            elif 'qr code' in response_lower:
                content_type = ImageContentType.QR_CODE
            elif 'document' in response_lower:
                content_type = ImageContentType.DOCUMENT
            elif 'photo' in response_lower or 'image' in response_lower:
                content_type = ImageContentType.PHOTO
            
            # Estimate confidence based on response quality
            confidence = 0.3 if len(response) < 50 else 0.7
            
            return VLMResult(
                content_description=content_description,
                detected_objects=detected_objects,
                detected_text=detected_text,
                suspicious_indicators=suspicious_indicators,
                content_type=content_type,
                confidence=confidence,
                security_assessment="Analysis completed with limited structure"
            )
            
        except Exception as e:
            logger.error(f"Failed to parse unstructured response: {e}")
            return self._create_empty_result("Response parsing failed")
    
    def _map_content_type(self, content_type_str: str) -> ImageContentType:
        """Map string content type to enum"""
        content_type_map = {
            'logo': ImageContentType.LOGO,
            'screenshot': ImageContentType.SCREENSHOT,
            'photo': ImageContentType.PHOTO,
            'document': ImageContentType.DOCUMENT,
            'qr_code': ImageContentType.QR_CODE,
            'barcode': ImageContentType.BARCODE,
            'unknown': ImageContentType.UNKNOWN
        }
        
        return content_type_map.get(content_type_str.lower(), ImageContentType.UNKNOWN)
    
    def _create_empty_result(self, reason: str = "Analysis failed") -> VLMResult:
        """Create empty VLM result when analysis fails"""
        return VLMResult(
            content_description=f"Unable to analyze image: {reason}",
            detected_objects=[],
            detected_text=[],
            suspicious_indicators=[],
            content_type=ImageContentType.UNKNOWN,
            confidence=0.0,
            security_assessment=f"Analysis failed: {reason}"
        )

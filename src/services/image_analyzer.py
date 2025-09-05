import os
import tempfile
import asyncio
import time
from typing import List, Optional, Dict, Any
from concurrent.futures import ThreadPoolExecutor, as_completed
from loguru import logger

from src.models.image_model import ImageAnalysis, ImageAnalysisResult, ImageSecurityLevel
from src.services.exif_analyzer import ExifAnalyzer
from src.services.vlm_analyzer import VLMAnalyzer
from src.services.hash_analyzer import HashAnalyzer
from src.utils.logger import log_performance_metric

class ImageAnalyzer:
    """Main service for comprehensive image analysis"""
    
    def __init__(self):
        self.exif_analyzer = ExifAnalyzer()
        self.vlm_analyzer = VLMAnalyzer()
        self.hash_analyzer = HashAnalyzer()
        
        # Configuration
        self.max_image_size = 10 * 1024 * 1024  # 10MB
        self.max_images_per_email = 5
        self.supported_extensions = {'.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp', '.tiff', '.tif'}
        self.temp_dir = None
    
    def analyze_email_images(self, image_paths: List[str]) -> ImageAnalysisResult:
        """Analyze all images from an email with comprehensive security analysis"""
        try:
            start_time = time.time()
            
            # Limit number of images to analyze
            if len(image_paths) > self.max_images_per_email:
                logger.warning(f"Too many images ({len(image_paths)}), analyzing first {self.max_images_per_email}")
                image_paths = image_paths[:self.max_images_per_email]
            
            # Create temp directory for processing
            self.temp_dir = tempfile.mkdtemp(prefix="email_image_analysis_")
            
            # Analyze images in parallel
            image_analyses = []
            suspicious_count = 0
            malicious_count = 0
            
            with ThreadPoolExecutor(max_workers=3) as executor:
                # Submit all image analysis tasks
                future_to_path = {
                    executor.submit(self._analyze_single_image, path): path 
                    for path in image_paths
                }
                
                # Collect results as they complete
                for future in as_completed(future_to_path):
                    image_path = future_to_path[future]
                    try:
                        analysis = future.result()
                        if analysis:
                            image_analyses.append(analysis)
                            
                            # Count security levels
                            if analysis.security_level == ImageSecurityLevel.SUSPICIOUS:
                                suspicious_count += 1
                            elif analysis.security_level == ImageSecurityLevel.MALICIOUS:
                                malicious_count += 1
                    
                    except Exception as e:
                        logger.error(f"Failed to analyze image {image_path}: {e}")
            
            # Clean up temp directory
            self._cleanup_temp_dir()
            
            duration = time.time() - start_time
            
            result = ImageAnalysisResult(
                images=image_analyses,
                total_images=len(image_paths),
                suspicious_count=suspicious_count,
                malicious_count=malicious_count,
                processing_time=duration
            )
            
            log_performance_metric("image_analysis_batch", duration, True, 
                                 total_images=len(image_paths), 
                                 analyzed=len(image_analyses))
            
            return result
            
        except Exception as e:
            logger.error(f"Failed to analyze email images: {e}")
            self._cleanup_temp_dir()
            return ImageAnalysisResult()
    
    def _analyze_single_image(self, image_path: str) -> Optional[ImageAnalysis]:
        """Analyze a single image with all analysis components"""
        try:
            # Validate image
            if not self._validate_image(image_path):
                return None
            
            # Get basic image info
            file_size = os.path.getsize(image_path)
            mime_type = self._get_mime_type(image_path)
            
            # Run all analysis components
            logger.debug(f"Starting analysis of {image_path}")
            
            # 1. ExifTool metadata analysis
            metadata_analysis = self.exif_analyzer.analyze_image_metadata(image_path)
            
            # 2. VLM content analysis
            content_analysis = self.vlm_analyzer.analyze_image_content(image_path)
            
            # 3. Hash analysis
            hash_analysis = self.hash_analyzer.analyze_image_hashes(image_path)
            
            # 4. Determine overall security level and confidence
            security_level, confidence, security_flags = self._determine_security_assessment(
                metadata_analysis, content_analysis, hash_analysis
            )
            
            analysis = ImageAnalysis(
                filename=os.path.basename(image_path),
                file_size=file_size,
                mime_type=mime_type,
                content_analysis=content_analysis,
                metadata_analysis=metadata_analysis,
                hash_analysis=hash_analysis,
                security_level=security_level,
                confidence=confidence,
                security_flags=security_flags
            )
            
            logger.debug(f"Completed analysis of {image_path}: {security_level.value}")
            return analysis
            
        except Exception as e:
            logger.error(f"Failed to analyze single image {image_path}: {e}")
            return None
    
    def _validate_image(self, image_path: str) -> bool:
        """Validate image file for analysis"""
        try:
            # Check if file exists
            if not os.path.exists(image_path):
                logger.warning(f"Image file does not exist: {image_path}")
                return False
            
            # Check file size
            file_size = os.path.getsize(image_path)
            if file_size > self.max_image_size:
                logger.warning(f"Image too large ({file_size} bytes): {image_path}")
                return False
            
            # Check file extension
            _, ext = os.path.splitext(image_path.lower())
            if ext not in self.supported_extensions:
                logger.warning(f"Unsupported image format {ext}: {image_path}")
                return False
            
            return True
            
        except Exception as e:
            logger.error(f"Image validation failed for {image_path}: {e}")
            return False
    
    def _get_mime_type(self, image_path: str) -> str:
        """Get MIME type of image file"""
        try:
            _, ext = os.path.splitext(image_path.lower())
            mime_types = {
                '.jpg': 'image/jpeg',
                '.jpeg': 'image/jpeg',
                '.png': 'image/png',
                '.gif': 'image/gif',
                '.bmp': 'image/bmp',
                '.webp': 'image/webp',
                '.tiff': 'image/tiff',
                '.tif': 'image/tiff'
            }
            return mime_types.get(ext, 'image/unknown')
        except Exception:
            return 'image/unknown'
    
    def _determine_security_assessment(self, metadata_analysis, content_analysis, hash_analysis) -> tuple:
        """Determine overall security level, confidence, and flags"""
        security_flags = []
        risk_score = 0.0
        
        # Analyze metadata flags
        if metadata_analysis.metadata_flags:
            security_flags.extend(metadata_analysis.metadata_flags)
            risk_score += len(metadata_analysis.metadata_flags) * 0.2
        
        # Analyze content indicators
        if content_analysis.suspicious_indicators:
            security_flags.extend(content_analysis.suspicious_indicators)
            risk_score += len(content_analysis.suspicious_indicators) * 0.3
        
        # Analyze hash indicators
        if hash_analysis.hash_matches:
            security_flags.extend(hash_analysis.hash_matches)
            risk_score += len(hash_analysis.hash_matches) * 0.4
        
        if hash_analysis.manipulation_detected:
            security_flags.append("Image manipulation detected")
            risk_score += 0.5
        
        if hash_analysis.steganography_indicators:
            security_flags.extend(hash_analysis.steganography_indicators)
            risk_score += len(hash_analysis.steganography_indicators) * 0.3
        
        # Determine security level based on risk score
        if risk_score >= 1.5:
            security_level = ImageSecurityLevel.MALICIOUS
        elif risk_score >= 0.8:
            security_level = ImageSecurityLevel.SUSPICIOUS
        elif risk_score >= 0.3:
            security_level = ImageSecurityLevel.SAFE
        else:
            security_level = ImageSecurityLevel.SAFE
        
        # Calculate confidence based on analysis quality
        confidence = min(0.95, max(0.1, 
            (content_analysis.confidence * 0.4) + 
            (0.8 if metadata_analysis.metadata_flags else 0.2) * 0.3 +
            (0.9 if hash_analysis.hash_matches else 0.5) * 0.3
        ))
        
        return security_level, confidence, security_flags
    
    def _cleanup_temp_dir(self):
        """Clean up temporary directory"""
        try:
            if self.temp_dir and os.path.exists(self.temp_dir):
                import shutil
                shutil.rmtree(self.temp_dir)
                self.temp_dir = None
        except Exception as e:
            logger.warning(f"Failed to cleanup temp directory: {e}")
    
    def extract_images_from_email(self, email_data) -> List[str]:
        """Extract image paths from email data"""
        image_paths = []
        
        try:
            # Extract from attachments
            if hasattr(email_data, 'attachments') and email_data.attachments:
                for attachment in email_data.attachments:
                    if isinstance(attachment, str):
                        # If attachment is a file path
                        if self._is_image_file(attachment):
                            image_paths.append(attachment)
                    elif hasattr(attachment, 'filename'):
                        # If attachment is an object with filename
                        if self._is_image_file(attachment.filename):
                            # Save attachment to temp file
                            temp_path = self._save_attachment_to_temp(attachment)
                            if temp_path:
                                image_paths.append(temp_path)
            
            # Extract inline images from HTML content
            if hasattr(email_data, 'html_body') and email_data.html_body:
                inline_images = self._extract_inline_images(email_data.html_body)
                image_paths.extend(inline_images)
            
            return image_paths
            
        except Exception as e:
            logger.error(f"Failed to extract images from email: {e}")
            return []
    
    def _is_image_file(self, filename: str) -> bool:
        """Check if file is an image based on extension"""
        if not filename:
            return False
        
        _, ext = os.path.splitext(filename.lower())
        return ext in self.supported_extensions
    
    def _save_attachment_to_temp(self, attachment) -> Optional[str]:
        """Save attachment to temporary file"""
        try:
            # Implementation depends on attachment object structure
            # This is a placeholder for the actual implementation
            return None
        except Exception as e:
            logger.error(f"Failed to save attachment to temp: {e}")
            return None
    
    def _extract_inline_images(self, html_content: str) -> List[str]:
        """Extract inline image paths from HTML content"""
        try:
            from bs4 import BeautifulSoup
            import re
            
            soup = BeautifulSoup(html_content, 'html.parser')
            image_paths = []
            
            # Find img tags
            for img in soup.find_all('img'):
                src = img.get('src')
                if src:
                    # Handle data URLs
                    if src.startswith('data:image/'):
                        temp_path = self._save_data_url_to_temp(src)
                        if temp_path:
                            image_paths.append(temp_path)
                    # Handle file paths
                    elif self._is_image_file(src):
                        image_paths.append(src)
            
            return image_paths
            
        except Exception as e:
            logger.error(f"Failed to extract inline images: {e}")
            return []
    
    def _save_data_url_to_temp(self, data_url: str) -> Optional[str]:
        """Save data URL image to temporary file"""
        try:
            import base64
            
            # Parse data URL
            if not data_url.startswith('data:image/'):
                return None
            
            # Extract base64 data
            header, data = data_url.split(',', 1)
            mime_type = header.split(':')[1].split(';')[0]
            
            # Decode base64
            image_data = base64.b64decode(data)
            
            # Save to temp file
            if not self.temp_dir:
                self.temp_dir = tempfile.mkdtemp(prefix="email_image_analysis_")
            
            # Determine file extension
            ext_map = {
                'image/jpeg': '.jpg',
                'image/png': '.png',
                'image/gif': '.gif',
                'image/webp': '.webp'
            }
            ext = ext_map.get(mime_type, '.bin')
            
            temp_path = os.path.join(self.temp_dir, f"inline_image_{len(os.listdir(self.temp_dir))}{ext}")
            
            with open(temp_path, 'wb') as f:
                f.write(image_data)
            
            return temp_path
            
        except Exception as e:
            logger.error(f"Failed to save data URL to temp: {e}")
            return None

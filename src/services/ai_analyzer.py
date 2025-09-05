import json
import time
import re
from typing import Optional, Dict, Any, List
import re as _re
import tempfile
import os
import httpx
import dns.resolver
from PIL import Image
import imagehash
from bs4 import BeautifulSoup

import google.generativeai as genai
from loguru import logger

from src.config.settings import settings
from src.models.email_model import EmailData, ThreatAnalysis, ThreatLevel, ThreatType, ActionRecommended
from src.models.image_model import ImageSecurityLevel
from src.services.image_analyzer import ImageAnalyzer
from src.utils.logger import log_api_call, log_performance_metric, log_security_event

class AIAnalyzer:
    """Service for analyzing emails using Google Gemini AI for security threats"""
    
    def __init__(self):
        self.model = None
        self.image_analyzer = ImageAnalyzer()
        self._initialize_ai()
    
    def _initialize_ai(self):
        """Initialize Google Gemini AI client"""
        try:
            genai.configure(api_key=settings.google_gemini_api_key)
            self.model = genai.GenerativeModel(settings.ai_model)
            logger.info(f"Google Gemini AI initialized with model: {settings.ai_model}")
        except Exception as e:
            logger.error(f"Failed to initialize Google Gemini AI: {e}")
            raise
    
    def analyze_email(self, email_data: EmailData) -> Optional[ThreatAnalysis]:
        """Analyze email for security threats using AI"""
        try:
            start_time = time.time()
            
            # Prepare email content for analysis
            analysis_content = self._prepare_email_content(email_data)

            # Enrich with link and attachment intelligence
            links = self._extract_links(analysis_content['text_content'])
            link_iocs = self._analyze_links(links)
            
            # Analyze images comprehensively
            image_analysis_result = None
            if email_data.attachments:
                image_paths = self._extract_image_paths_from_email(email_data)
                if image_paths:
                    logger.info(f"Found {len(image_paths)} images to analyze")
                    image_analysis_result = self.image_analyzer.analyze_email_images(image_paths)
                    logger.info(f"Image analysis completed: {image_analysis_result.total_images} processed, {image_analysis_result.suspicious_count} suspicious, {image_analysis_result.malicious_count} malicious")
            
            analysis_content['urls_found'] = links
            analysis_content['url_iocs'] = link_iocs
            analysis_content['image_analysis'] = image_analysis_result
            
            # Create AI prompt
            prompt = self._create_analysis_prompt(analysis_content)
            
            # Send to Gemini AI
            response = self._send_to_ai(prompt)
            
            # Parse AI response
            threat_analysis = self._parse_ai_response(response, email_data.message_id, image_analysis_result)
            
            duration = time.time() - start_time
            log_performance_metric("ai_analysis", duration, True, message_id=email_data.message_id)
            log_api_call("gemini", "analyze_email", duration, message_id=email_data.message_id)
            
            if threat_analysis:
                log_security_event(
                    "ai_analysis_completed",
                    email_data.message_id,
                    threat_analysis.threat_level.value,
                    confidence=threat_analysis.confidence,
                    threat_types=[t.value for t in threat_analysis.threat_types]
                )
            
            return threat_analysis
            
        except Exception as e:
            logger.error(f"AI analysis failed for email {email_data.message_id}: {e}")
            return None

    def _extract_links(self, text: str) -> List[str]:
        pattern = _re.compile(r"https?://[\w\-._~:/?#\[\]@!$&'()*+,;=%]+", _re.I)
        return list({m.group(0) for m in pattern.finditer(text or '')})[:25]

    def _analyze_links(self, links: List[str], vt_block_seconds: int = 6) -> List[Dict[str, Any]]:
        results = []
        for url in links:
            info: Dict[str, Any] = {'url': url}
            try:
                hostname = _re.sub(r'^https?://', '', url).split('/')[0]
                info['host'] = hostname
                # DNS A/AAAA
                try:
                    info['dns_a'] = [str(r) for r in dns.resolver.resolve(hostname, 'A', lifetime=2)]
                except Exception:
                    info['dns_a'] = []
                try:
                    info['dns_aaaa'] = [str(r) for r in dns.resolver.resolve(hostname, 'AAAA', lifetime=2)]
                except Exception:
                    info['dns_aaaa'] = []
                # HTTP HEAD
                try:
                    with httpx.Client(timeout=3, follow_redirects=True) as client:
                        r = client.head(url)
                        info['http_status'] = r.status_code
                        info['final_url'] = str(r.url)
                except Exception:
                    info['http_status'] = None
                # VirusTotal URL analysis (if key present)
                try:
                    if settings.virustotal_api_key:
                        vt_headers = {'x-apikey': settings.virustotal_api_key}
                        with httpx.Client(timeout=6) as client:
                            import base64 as _b64
                            url_id = _b64.urlsafe_b64encode(url.encode()).decode().strip('=')
                            r = client.get(f'https://www.virustotal.com/api/v3/urls/{url_id}', headers=vt_headers)
                            if r.status_code == 404:
                                client.post('https://www.virustotal.com/api/v3/urls', headers=vt_headers, data={'url': url})
                                # poll briefly for the first result
                                deadline = time.time() + max(0, vt_block_seconds)
                                while time.time() < deadline:
                                    rr = client.get(f'https://www.virustotal.com/api/v3/urls/{url_id}', headers=vt_headers)
                                    if rr.status_code == 200:
                                        r = rr
                                        break
                                    time.sleep(1)
                            if r.status_code == 200:
                                data = r.json().get('data', {}).get('attributes', {})
                                stats = data.get('last_analysis_stats') or {}
                                info['vt_last_analysis_stats'] = stats
                                info['vt_reputation'] = data.get('reputation')
                                info['vt_verdict'] = (
                                    'malicious' if (stats.get('malicious', 0) or 0) > 0 else
                                    'suspicious' if (stats.get('suspicious', 0) or 0) > 0 else
                                    'harmless' if (stats.get('harmless', 0) or 0) > 0 else
                                    'undetected'
                                )
                except Exception:
                    pass

                # Simple heuristics
                info['looks_like_ip'] = bool(_re.match(r'^\d+\.\d+\.\d+\.\d+$', hostname))
                info['has_unicode'] = any(ord(c) > 127 for c in hostname)
            finally:
                results.append(info)
        return results[:25]

    def _extract_image_paths_from_email(self, email_data: EmailData) -> List[str]:
        """Extract image file paths from email attachments"""
        image_paths = []
        
        try:
            if email_data.attachments:
                for attachment in email_data.attachments:
                    if isinstance(attachment, str):
                        # Check if it's an image file
                        if self._is_image_file(attachment):
                            image_paths.append(attachment)
            
            return image_paths
            
        except Exception as e:
            logger.error(f"Failed to extract image paths from email: {e}")
            return []
    
    def _is_image_file(self, filename: str) -> bool:
        """Check if file is an image based on extension"""
        if not filename:
            return False
        
        image_extensions = {'.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp', '.tiff', '.tif'}
        _, ext = os.path.splitext(filename.lower())
        return ext in image_extensions
    
    def _prepare_email_content(self, email_data: EmailData) -> Dict[str, Any]:
        """Prepare email content for AI analysis"""
        # Clean and truncate content
        text_content = self._clean_content(email_data.text_body or "")
        html_content = self._clean_content(email_data.html_body or "")
        
        # Extract text from HTML if no text content
        if not text_content and html_content:
            text_content = self._extract_text_from_html(html_content)
        
        # Truncate content to avoid token limits
        max_length = settings.max_content_length
        if len(text_content) > max_length:
            text_content = text_content[:max_length] + "..."
        
        # Extract key headers for analysis
        key_headers = {
            'From': email_data.sender,
            'To': email_data.recipient,
            'Subject': email_data.subject,
            'Date': email_data.date_received.isoformat(),
            'Reply-To': email_data.headers.get('Reply-To', ''),
            'Return-Path': email_data.headers.get('Return-Path', ''),
            'X-Mailer': email_data.headers.get('X-Mailer', ''),
            'Message-ID': email_data.headers.get('Message-ID', ''),
        }
        
        return {
            'subject': email_data.subject,
            'sender': email_data.sender,
            'recipient': email_data.recipient,
            'date': email_data.date_received.isoformat(),
            'text_content': text_content,
            'html_content': html_content,
            'headers': key_headers,
            'attachments': email_data.attachments
        }
    
    def _clean_content(self, content: str) -> str:
        """Clean and sanitize email content"""
        if not content:
            return ""
        
        # Remove excessive whitespace
        content = re.sub(r'\s+', ' ', content)
        
        # Remove HTML tags if present
        content = re.sub(r'<[^>]+>', '', content)
        
        # Decode HTML entities
        content = content.replace('&nbsp;', ' ').replace('&amp;', '&').replace('&lt;', '<').replace('&gt;', '>')
        
        return content.strip()
    
    def _extract_text_from_html(self, html_content: str) -> str:
        """Extract plain text from HTML content"""
        try:
            soup = BeautifulSoup(html_content, 'html.parser')
            return soup.get_text(separator=' ', strip=True)
        except Exception as e:
            logger.warning(f"Failed to extract text from HTML: {e}")
            return html_content
    
    def _create_analysis_prompt(self, email_content: Dict[str, Any]) -> str:
        """Create structured prompt for AI analysis"""
        
        # Format image analysis for prompt
        image_analysis_text = ""
        if email_content.get('image_analysis'):
            img_analysis = email_content['image_analysis']
            image_analysis_text = f"""
IMAGE ANALYSIS RESULTS:
Total Images: {img_analysis.total_images}
Suspicious Images: {img_analysis.suspicious_count}
Malicious Images: {img_analysis.malicious_count}
Processing Time: {img_analysis.processing_time:.2f}s

Image Details:
{self._format_image_analysis_for_prompt(img_analysis)}
"""
        
        prompt = f"""
You are an expert email security analyst. Analyze the following email for security threats and return a JSON response.

EMAIL TO ANALYZE:
Subject: {email_content['subject']}
From: {email_content['sender']}
To: {email_content['recipient']}
Date: {email_content['date']}
Attachments: {', '.join(email_content['attachments']) if email_content['attachments'] else 'None'}

Headers:
{json.dumps(email_content['headers'], indent=2)}

Content:
{email_content['text_content']}

URL INTELLIGENCE (pre-analysis):
{json.dumps({
    'urls_found': email_content.get('urls_found', []),
    'url_iocs': email_content.get('url_iocs', [])
}, indent=2)}

{image_analysis_text}

ANALYSIS REQUIREMENTS:
1. Analyze for phishing attempts, malware indicators, spam characteristics, social engineering tactics, suspicious links, and data exfiltration attempts
2. Consider sender reputation, urgency tactics, suspicious URLs, attachment types, and content patterns
3. Evaluate image-based threats (malicious QR codes, fake logos, inappropriate content, steganography)
4. Consider image manipulation and metadata anomalies
5. Evaluate the overall threat level and provide a confidence score

RESPONSE FORMAT (JSON only):
{{
    "threat_level": "LOW|MEDIUM|HIGH|CRITICAL",
    "threat_types": ["phishing", "malware", "spam", "social_engineering", "suspicious_links", "data_exfiltration"],
    "confidence": 0-100,
    "explanation": "Detailed explanation of findings and reasoning including image analysis if applicable",
    "action_recommended": "ALLOW|QUARANTINE|BLOCK"
}}

IMPORTANT:
- Return ONLY valid JSON
- threat_level must be one of: LOW, MEDIUM, HIGH, CRITICAL
- threat_types must be an array of detected threat types
- confidence must be 0-100 integer
- action_recommended must be one of: ALLOW, QUARANTINE, BLOCK
- Factor in image analysis results in your threat assessment
- Be thorough but objective in your analysis
"""
        return prompt
    
    def _send_to_ai(self, prompt: str) -> str:
        """Send prompt to Google Gemini AI"""
        try:
            response = self.model.generate_content(prompt)
            return response.text
        except Exception as e:
            logger.error(f"Failed to get AI response: {e}")
            raise
    
    def _parse_ai_response(self, response: str, message_id: str, image_analysis_result=None) -> Optional[ThreatAnalysis]:
        """Parse AI response and create ThreatAnalysis object"""
        try:
            # Extract JSON from response
            json_match = re.search(r'\{.*\}', response, re.DOTALL)
            if not json_match:
                logger.error(f"No JSON found in AI response for {message_id}")
                return self._create_fallback_analysis(message_id)
            
            json_str = json_match.group()
            data = json.loads(json_str)
            
            # Validate required fields
            required_fields = ['threat_level', 'threat_types', 'confidence', 'explanation', 'action_recommended']
            for field in required_fields:
                if field not in data:
                    logger.error(f"Missing field '{field}' in AI response for {message_id}")
                    return self._create_fallback_analysis(message_id)
            
            # Create ThreatAnalysis object
            threat_analysis = ThreatAnalysis(
                message_id=message_id,
                threat_level=ThreatLevel(data['threat_level']),
                threat_types=[ThreatType(t) for t in data['threat_types']],
                confidence=int(data['confidence']),
                explanation=data['explanation'],
                action_recommended=ActionRecommended(data['action_recommended']),
                image_analysis=image_analysis_result
            )
            
            logger.info(f"AI analysis completed for {message_id}: {threat_analysis.threat_level.value} (confidence: {threat_analysis.confidence})")
            return threat_analysis
            
        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON in AI response for {message_id}: {e}")
            return self._create_fallback_analysis(message_id)
        except ValueError as e:
            logger.error(f"Invalid enum value in AI response for {message_id}: {e}")
            return self._create_fallback_analysis(message_id)
        except Exception as e:
            logger.error(f"Failed to parse AI response for {message_id}: {e}")
            return self._create_fallback_analysis(message_id)
    
    def _create_fallback_analysis(self, message_id: str) -> ThreatAnalysis:
        """Create fallback analysis when AI response parsing fails"""
        logger.warning(f"Creating fallback analysis for {message_id}")
        
        return ThreatAnalysis(
            message_id=message_id,
            threat_level=ThreatLevel.MEDIUM,
            threat_types=[ThreatType.SPAM],
            confidence=50,
            explanation="AI analysis failed - fallback analysis created. Manual review recommended.",
            action_recommended=ActionRecommended.QUARANTINE
        )
    
    def _format_links_for_prompt(self, link_iocs: List[Dict[str, Any]]) -> str:
        """Format link analysis results for AI prompt"""
        if not link_iocs:
            return "No links found or analyzed."
        
        formatted = []
        for ioc in link_iocs:
            url = ioc.get('url', 'Unknown URL')
            host = ioc.get('host', 'Unknown host')
            dns_a = ioc.get('dns_a', [])
            http_status = ioc.get('http_status', 'Unknown')
            vt_verdict = ioc.get('vt_verdict', 'Unknown')
            
            formatted.append(f"URL: {url}")
            formatted.append(f"  Host: {host}")
            formatted.append(f"  DNS A: {', '.join(dns_a) if dns_a else 'No A records'}")
            formatted.append(f"  HTTP Status: {http_status}")
            formatted.append(f"  VT Verdict: {vt_verdict}")
            formatted.append("")
        
        return "\n".join(formatted)
    
    def _format_image_analysis_for_prompt(self, image_analysis_result) -> str:
        """Format image analysis results for AI prompt"""
        if not image_analysis_result or not image_analysis_result.images:
            return "No images analyzed."
        
        formatted = []
        for i, img in enumerate(image_analysis_result.images, 1):
            formatted.append(f"Image {i}: {img.filename}")
            formatted.append(f"  Security Level: {img.security_level.value}")
            formatted.append(f"  Confidence: {img.confidence:.2f}")
            formatted.append(f"  Content Type: {img.content_analysis.content_type.value}")
            formatted.append(f"  Content Description: {img.content_analysis.content_description}")
            
            if img.content_analysis.suspicious_indicators:
                formatted.append(f"  Suspicious Indicators: {', '.join(img.content_analysis.suspicious_indicators)}")
            
            if img.metadata_analysis.suspicious_metadata:
                formatted.append(f"  Metadata Flags: {', '.join(img.metadata_analysis.suspicious_metadata)}")
            
            if img.hash_analysis.hash_matches:
                formatted.append(f"  Hash Matches: {', '.join(img.hash_analysis.hash_matches)}")
            
            if img.hash_analysis.manipulation_detected:
                formatted.append("  Image Manipulation: DETECTED")
            
            if img.hash_analysis.steganography_indicators:
                formatted.append(f"  Steganography: {', '.join(img.hash_analysis.steganography_indicators)}")
            
            formatted.append("")
        
        return "\n".join(formatted)
    
    def test_connection(self) -> bool:
        """Test Google Gemini AI connection"""
        try:
            start_time = time.time()
            
            test_prompt = "Respond with 'OK' if you can process this request."
            response = self.model.generate_content(test_prompt)
            
            duration = time.time() - start_time
            log_performance_metric("ai_test_connection", duration, True)
            
            logger.info("Google Gemini AI connection test successful")
            return True
            
        except Exception as e:
            logger.error(f"Google Gemini AI connection test failed: {e}")
            return False

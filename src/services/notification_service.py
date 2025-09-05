import smtplib
import time
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Optional

from loguru import logger

from src.config.settings import settings
from src.models.email_model import EmailData, ThreatAnalysis, ThreatLevel, ActionRecommended
from src.utils.logger import log_performance_metric, log_security_event

class NotificationService:
    """Service for sending email security alerts"""
    
    def __init__(self):
        self.smtp_server = settings.smtp_server
        self.smtp_port = settings.smtp_port
        self.smtp_username = settings.smtp_username
        self.smtp_password = settings.smtp_password
        self.notification_email = settings.notification_email
    
    def should_send_notification(self, threat_analysis: ThreatAnalysis) -> bool:
        """Determine if notification should be sent based on threat level and confidence"""
        if threat_analysis.threat_level == ThreatLevel.CRITICAL:
            return threat_analysis.confidence >= settings.critical_threat_confidence_threshold
        elif threat_analysis.threat_level == ThreatLevel.HIGH:
            return threat_analysis.confidence >= settings.high_threat_confidence_threshold
        else:
            return False
    
    def send_threat_alert(self, email_data: EmailData, threat_analysis: ThreatAnalysis) -> bool:
        """Send threat alert email notification"""
        try:
            start_time = time.time()
            
            if not self.should_send_notification(threat_analysis):
                logger.info(f"Notification skipped for {email_data.message_id} - below threshold")
                return True
            
            # Create email message
            msg = self._create_alert_message(email_data, threat_analysis)
            
            # Send email
            # Prefer Gmail API path if available via GmailService to avoid duplicate SMTP + Gmail
            try:
                from src.services.gmail_service import GmailService
                gmail = GmailService()
                success = gmail.send_email(self.notification_email, msg['Subject'], msg.get_payload()[-1].get_payload())
            except Exception:
                success = self._send_email(msg)
            
            duration = time.time() - start_time
            log_performance_metric("send_notification", duration, success, message_id=email_data.message_id)
            
            if success:
                log_security_event(
                    "notification_sent",
                    email_data.message_id,
                    threat_analysis.threat_level.value,
                    alert_level=self._get_alert_level(threat_analysis)
                )
                logger.info(f"Threat alert sent for {email_data.message_id}")
            else:
                logger.error(f"Failed to send threat alert for {email_data.message_id}")
            
            return success
            
        except Exception as e:
            logger.error(f"Error sending threat alert for {email_data.message_id}: {e}")
            return False
    
    def _create_alert_message(self, email_data: EmailData, threat_analysis: ThreatAnalysis) -> MIMEMultipart:
        """Create HTML email alert message"""
        msg = MIMEMultipart('alternative')
        msg['Subject'] = f"🚨 SECURITY ALERT: {threat_analysis.threat_level.value} Threat Detected"
        msg['From'] = self.smtp_username
        msg['To'] = self.notification_email
        
        # Create HTML content
        html_content = self._create_html_alert_content(email_data, threat_analysis)
        html_part = MIMEText(html_content, 'html')
        msg.attach(html_part)
        
        return msg
    
    def _create_html_alert_content(self, email_data: EmailData, threat_analysis: ThreatAnalysis) -> str:
        """Create beautiful HTML content for threat alert"""
        threat_color = self._get_threat_color(threat_analysis.threat_level)
        alert_level = self._get_alert_level(threat_analysis)
        
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <style>
        body {{ font-family: Arial, sans-serif; margin: 0; padding: 20px; background-color: #f5f5f5; }}
        .container {{ max-width: 800px; margin: 0 auto; background-color: white; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .header {{ background-color: {threat_color}; color: white; padding: 20px; border-radius: 10px 10px 0 0; text-align: center; }}
        .content {{ padding: 30px; }}
        .threat-badge {{ display: inline-block; background-color: {threat_color}; color: white; padding: 8px 16px; border-radius: 20px; font-weight: bold; margin: 10px 0; }}
        .confidence-bar {{ background-color: #e0e0e0; border-radius: 10px; height: 20px; margin: 10px 0; }}
        .confidence-fill {{ background-color: {threat_color}; height: 100%; border-radius: 10px; transition: width 0.3s; }}
        .section {{ margin: 20px 0; padding: 15px; border-left: 4px solid {threat_color}; background-color: #f9f9f9; }}
        .threat-types {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 10px 0; }}
        .threat-type {{ background-color: #ff6b6b; color: white; padding: 5px 10px; border-radius: 15px; font-size: 12px; }}
        .email-details {{ background-color: #f8f9fa; padding: 15px; border-radius: 5px; margin: 10px 0; }}
        .action-recommended {{ background-color: #fff3cd; border: 1px solid #ffeaa7; padding: 15px; border-radius: 5px; margin: 15px 0; }}
        .footer {{ background-color: #f8f9fa; padding: 20px; text-align: center; border-radius: 0 0 10px 10px; color: #6c757d; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🚨 Email Security Threat Detected</h1>
            <p>Automated security analysis has identified a potential threat</p>
        </div>
        
        <div class="content">
            <div class="section">
                <h2>Threat Assessment</h2>
                <div class="threat-badge">{threat_analysis.threat_level.value} THREAT</div>
                <p><strong>Alert Level:</strong> {alert_level}</p>
                <p><strong>Confidence:</strong> {threat_analysis.confidence}%</p>
                <div class="confidence-bar">
                    <div class="confidence-fill" style="width: {threat_analysis.confidence}%"></div>
                </div>
            </div>
            
            <div class="section">
                <h2>Detected Threat Types</h2>
                <div class="threat-types">
                    {self._create_threat_type_badges(threat_analysis.threat_types)}
                </div>
            </div>
            
            <div class="section">
                <h2>AI Analysis</h2>
                <p>{threat_analysis.explanation}</p>
            </div>
            
            <div class="action-recommended">
                <h3>🛡️ Recommended Action</h3>
                <div class="action-badge" style="background-color: {self._get_action_color(threat_analysis.action_recommended)}; color: white; padding: 8px 16px; border-radius: 4px; display: inline-block; font-weight: bold; margin: 10px 0;">
                    {threat_analysis.action_recommended.value.upper()}
                </div>
                <p>Please review this email carefully and take appropriate action.</p>
            </div>
            
            <div class="section">
                <h2>Original Email Details</h2>
                <div class="email-details">
                    <p><strong>Subject:</strong> {email_data.subject}</p>
                    <p><strong>From:</strong> {email_data.sender}</p>
                    <p><strong>To:</strong> {email_data.recipient}</p>
                    <p><strong>Date:</strong> {email_data.date_received.strftime('%Y-%m-%d %H:%M:%S')}</p>
                    <p><strong>Message ID:</strong> {email_data.message_id}</p>
                    {f'<p><strong>Attachments:</strong> {", ".join(email_data.attachments)}</p>' if email_data.attachments else ''}
                </div>
            </div>
            
            {self._create_email_preview_section(email_data)}
            
            {self._create_image_analysis_section(threat_analysis)}
        </div>
        
        <div class="footer">
            <p>This alert was generated automatically by the Email Security Analyzer</p>
            <p>Analysis performed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
    </div>
</body>
</html>
        """
        
        return html
    
    def _get_threat_color(self, threat_level: ThreatLevel) -> str:
        """Get color for threat level"""
        colors = {
            ThreatLevel.LOW: "#28a745",
            ThreatLevel.MEDIUM: "#ffc107",
            ThreatLevel.HIGH: "#fd7e14",
            ThreatLevel.CRITICAL: "#dc3545"
        }
        return colors.get(threat_level, "#6c757d")
    
    def _get_action_color(self, action_recommended: ActionRecommended) -> str:
        """Get color for action recommended"""
        colors = {
            ActionRecommended.ALLOW: "#28a745",  # Green for allow
            ActionRecommended.QUARANTINE: "#ffc107",  # Yellow for quarantine
            ActionRecommended.BLOCK: "#dc3545"  # Red for block
        }
        return colors.get(action_recommended, "#6c757d")
    
    def _get_alert_level(self, threat_analysis: ThreatAnalysis) -> str:
        """Get alert level based on threat level and confidence"""
        if threat_analysis.threat_level == ThreatLevel.CRITICAL:
            return "CRITICAL ALERT"
        elif threat_analysis.threat_level == ThreatLevel.HIGH:
            return "HIGH PRIORITY"
        else:
            return "MEDIUM PRIORITY"
    
    def _create_threat_type_badges(self, threat_types) -> str:
        """Create HTML badges for threat types"""
        threat_colors = {
            "phishing": "#e74c3c",
            "malware": "#8e44ad",
            "spam": "#f39c12",
            "social_engineering": "#e67e22",
            "suspicious_links": "#3498db",
            "data_exfiltration": "#c0392b"
        }
        
        badges = []
        for threat_type in threat_types:
            color = threat_colors.get(threat_type.value, "#6c757d")
            badges.append(f'<span class="threat-type" style="background-color: {color};">{threat_type.value.upper()}</span>')
        
        return "".join(badges)
    
    def _create_email_preview_section(self, email_data: EmailData) -> str:
        """Create email content preview section"""
        content = email_data.text_body or email_data.html_body or "No content available"
        
        # Truncate content for preview
        if len(content) > 500:
            content = content[:500] + "..."
        
        # Clean HTML for preview
        content = content.replace('<', '&lt;').replace('>', '&gt;')
        
        return f"""
            <div class="section">
                <h2>Email Content Preview</h2>
                <div class="email-details">
                    <pre style="white-space: pre-wrap; font-family: inherit; margin: 0;">{content}</pre>
                </div>
            </div>
        """
    
    def _create_image_analysis_section(self, threat_analysis) -> str:
        """Create image analysis section for notification"""
        if not threat_analysis.image_analysis or not threat_analysis.image_analysis.images:
            return ""
        
        images = threat_analysis.image_analysis.images
        total_images = threat_analysis.image_analysis.total_images
        suspicious_count = threat_analysis.image_analysis.suspicious_count
        malicious_count = threat_analysis.image_analysis.malicious_count
        
        # Create image analysis summary
        summary_html = f"""
            <div class="section">
                <h2>🖼️ Images Analyzed ({total_images} total)</h2>
                <div class="image-summary" style="margin: 10px 0; padding: 10px; background-color: #f8f9fa; border-radius: 5px;">
                    <p><strong>Summary:</strong> {suspicious_count} suspicious, {malicious_count} malicious images detected</p>
                    <p><strong>Processing Time:</strong> {threat_analysis.image_analysis.processing_time:.2f}s</p>
                </div>
        """
        
        # Create detailed image analysis
        for i, img in enumerate(images, 1):
            security_color = {
                "SAFE": "#28a745",
                "SUSPICIOUS": "#ffc107", 
                "MALICIOUS": "#dc3545",
                "UNKNOWN": "#6c757d"
            }.get(img.security_level.value, "#6c757d")
            
            image_html = f"""
                <div class="image-analysis" style="margin: 15px 0; padding: 15px; border: 1px solid #dee2e6; border-radius: 5px;">
                    <h3 style="margin: 0 0 10px 0; color: {security_color};">Image {i}: {img.filename}</h3>
                    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; font-size: 14px;">
                        <div>
                            <p><strong>Security Level:</strong> <span style="color: {security_color}; font-weight: bold;">{img.security_level.value}</span></p>
                            <p><strong>Confidence:</strong> {img.confidence:.1%}</p>
                            <p><strong>Content Type:</strong> {img.content_analysis.content_type.value.title()}</p>
                            <p><strong>File Size:</strong> {img.file_size:,} bytes</p>
                        </div>
                        <div>
                            <p><strong>Description:</strong> {img.content_analysis.content_description}</p>
                        </div>
                    </div>
            """
            
            # Add security indicators
            if img.security_flags:
                flags_html = "<div style='margin-top: 10px;'><strong>Security Flags:</strong><ul style='margin: 5px 0; padding-left: 20px;'>"
                for flag in img.security_flags[:5]:  # Limit to first 5 flags
                    flags_html += f"<li style='color: #dc3545;'>{flag}</li>"
                flags_html += "</ul></div>"
                image_html += flags_html
            
            # Add suspicious indicators
            if img.content_analysis.suspicious_indicators:
                indicators_html = "<div style='margin-top: 10px;'><strong>Suspicious Indicators:</strong><ul style='margin: 5px 0; padding-left: 20px;'>"
                for indicator in img.content_analysis.suspicious_indicators[:3]:  # Limit to first 3
                    indicators_html += f"<li style='color: #fd7e14;'>{indicator}</li>"
                indicators_html += "</ul></div>"
                image_html += indicators_html
            
            # Add metadata flags
            if img.metadata_analysis.metadata_flags:
                metadata_html = "<div style='margin-top: 10px;'><strong>Metadata Flags:</strong><ul style='margin: 5px 0; padding-left: 20px;'>"
                for flag in img.metadata_analysis.metadata_flags[:3]:  # Limit to first 3
                    metadata_html += f"<li style='color: #6f42c1;'>{flag}</li>"
                metadata_html += "</ul></div>"
                image_html += metadata_html
            
            # Add hash analysis
            if img.hash_analysis.manipulation_detected or img.hash_analysis.steganography_indicators:
                hash_html = "<div style='margin-top: 10px;'><strong>Hash Analysis:</strong><ul style='margin: 5px 0; padding-left: 20px;'>"
                if img.hash_analysis.manipulation_detected:
                    hash_html += "<li style='color: #dc3545;'>Image manipulation detected</li>"
                for indicator in img.hash_analysis.steganography_indicators[:2]:  # Limit to first 2
                    hash_html += f"<li style='color: #e83e8c;'>{indicator}</li>"
                hash_html += "</ul></div>"
                image_html += hash_html
            
            image_html += "</div>"
            summary_html += image_html
        
        summary_html += "</div>"
        return summary_html
    
    def _send_email(self, msg: MIMEMultipart) -> bool:
        """Send email via SMTP"""
        try:
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.smtp_username, self.smtp_password)
                server.send_message(msg)
            
            return True
            
        except smtplib.SMTPAuthenticationError as e:
            logger.error(f"SMTP authentication failed: {e}")
            return False
        except smtplib.SMTPException as e:
            logger.error(f"SMTP error: {e}")
            return False
        except Exception as e:
            logger.error(f"Failed to send email: {e}")
            return False
    
    def test_connection(self) -> bool:
        """Test SMTP connection"""
        try:
            start_time = time.time()
            
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.smtp_username, self.smtp_password)
            
            duration = time.time() - start_time
            log_performance_metric("smtp_test_connection", duration, True)
            
            logger.info("SMTP connection test successful")
            return True
            
        except Exception as e:
            logger.error(f"SMTP connection test failed: {e}")
            return False

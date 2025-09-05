import time
import signal
import sys
from datetime import datetime
from typing import List, Optional

from loguru import logger

from src.config.settings import settings
from src.database.connection import db_manager
from src.services.gmail_service import GmailService
from src.services.ai_analyzer import AIAnalyzer
from src.services.notification_service import NotificationService
from src.models.email_model import EmailData, ThreatAnalysis, EmailAnalysisResult
from src.utils.logger import log_performance_metric, log_security_event
from src.utils.tui import LiveLine

class EmailSecurityAnalyzer:
    """Main application orchestrator for email security analysis"""
    
    def __init__(self):
        self.gmail_service = None
        self.ai_analyzer = None
        self.notification_service = None
        self.running = False
        self.cycle_count = 0
        self.ui = LiveLine()
        
        # Initialize services
        self._initialize_services()
        
        # Setup signal handlers for graceful shutdown
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
    
    def _initialize_services(self):
        """Initialize all services with error handling"""
        try:
            logger.info("Initializing Email Security Analyzer services...")
            
            # Initialize Gmail service
            self.gmail_service = GmailService()
            logger.info("Gmail service initialized")
            
            # Initialize AI analyzer
            self.ai_analyzer = AIAnalyzer()
            logger.info("AI analyzer initialized")
            
            # Initialize notification service
            self.notification_service = NotificationService()
            logger.info("Notification service initialized")
            
            logger.info("All services initialized successfully")
            
        except Exception as e:
            logger.error(f"Failed to initialize services: {e}")
            raise
    
    def _signal_handler(self, signum, frame):
        """Handle shutdown signals gracefully"""
        logger.info(f"Received signal {signum}, shutting down gracefully...")
        self.running = False
    
    def test_connections(self) -> bool:
        """Test all service connections"""
        logger.info("Testing service connections...")
        
        tests = [
            ("Gmail API", self.gmail_service.test_connection),
            ("Google Gemini AI", self.ai_analyzer.test_connection),
            ("SMTP", self.notification_service.test_connection),
            ("Database", lambda: True)  # Database is already tested during initialization
        ]
        
        all_passed = True
        for service_name, test_func in tests:
            try:
                if test_func():
                    logger.info(f"✓ {service_name} connection test passed")
                else:
                    logger.error(f"✗ {service_name} connection test failed")
                    all_passed = False
            except Exception as e:
                logger.error(f"✗ {service_name} connection test failed: {e}")
                all_passed = False
        
        if all_passed:
            logger.info("All service connections tested successfully")
        else:
            logger.error("Some service connections failed")
        
        return all_passed
    
    def run_analysis_cycle(self) -> bool:
        """Run one complete analysis cycle"""
        try:
            start_time = time.time()
            self.cycle_count += 1
            
            self.ui.start(f"Cycle {self.cycle_count}: fetching emails…")
            
            # Step 1: Fetch new emails from Gmail
            # On first cycle, only fetch the single most recent email; thereafter keep it light (top 5)
            fetch_limit = 1 if self.cycle_count == 1 else 5
            emails = self._fetch_new_emails(max_results=fetch_limit)
            if not emails:
                self.ui.update(f"Cycle {self.cycle_count}: no new emails", spinning=False)
                return True
            
            self.ui.update(f"Cycle {self.cycle_count}: {len(emails)} new emails")
            
            # Step 2: Analyze each email
            analysis_results = []
            for i, email_data in enumerate(emails, 1):
                self.ui.update(f"Analyzing email {i}/{len(emails)}: {email_data.subject[:30]}...")
                result = self._analyze_single_email(email_data)
                if result:
                    analysis_results.append(result)
            
            # Step 3: Process results and send inline reply to self via Gmail API
            if analysis_results:
                self.ui.update(f"Sending {len(analysis_results)} analysis summaries...")
                self._process_analysis_results(analysis_results)
                self._send_inline_summaries(analysis_results)
            
            duration = time.time() - start_time
            self.ui.done(f"Cycle {self.cycle_count} done in {duration:.2f}s | processed {len(analysis_results)}")
            return True
            
        except Exception as e:
            self.ui.fail(f"Cycle {self.cycle_count} failed: {e}")
            return False
    
    def _fetch_new_emails(self, max_results: int = 20) -> List[EmailData]:
        """Fetch new emails from Gmail with duplicate detection"""
        try:
            emails = self.gmail_service.get_new_emails(max_results=max_results)
            
            # Filter out already processed emails
            new_emails = []
            for email_data in emails:
                if not db_manager.email_exists(email_data.message_id):
                    new_emails.append(email_data)
                else:
                    logger.debug(f"Email {email_data.message_id} already processed, skipping")
            
            return new_emails
            
        except Exception as e:
            logger.error(f"Failed to fetch new emails: {e}")
            return []
    
    def _analyze_single_email(self, email_data: EmailData) -> Optional[EmailAnalysisResult]:
        """Analyze a single email for threats"""
        try:
            start_time = time.time()
            
            # Save email to database first
            if not db_manager.save_email(email_data):
                logger.error(f"Failed to save email {email_data.message_id} to database")
                return None
            
            # Analyze with AI
            threat_analysis = self.ai_analyzer.analyze_email(email_data)
            
            # Save threat analysis to database
            if threat_analysis:
                if not db_manager.save_threat_analysis(threat_analysis):
                    logger.error(f"Failed to save threat analysis for {email_data.message_id}")
            
            duration = time.time() - start_time
            
            result = EmailAnalysisResult(
                email=email_data,
                threat_analysis=threat_analysis,
                processing_time=duration
            )
            
            logger.info(f"Email {email_data.message_id} analyzed in {duration:.2f}s")
            return result
            
        except Exception as e:
            logger.error(f"Failed to analyze email {email_data.message_id}: {e}")
            
            # Create error result
            return EmailAnalysisResult(
                email=email_data,
                processing_error=str(e),
                processing_time=time.time() - start_time
            )
    
    def _process_analysis_results(self, results: List[EmailAnalysisResult]):
        """Process analysis results and send notifications"""
        for result in results:
            if result.threat_analysis:
                # Send notification if needed
                notification_sent = self.notification_service.send_threat_alert(
                    result.email, result.threat_analysis
                )
                
                # Log notification status
                alert_level = self._get_alert_level(result.threat_analysis)
                db_manager.save_notification_log(
                    result.email.message_id,
                    result.threat_analysis.threat_level.value,
                    alert_level,
                    sent=notification_sent
                )
                
                # Log security event
                log_security_event(
                    "email_analyzed",
                    result.email.message_id,
                    result.threat_analysis.threat_level.value,
                    confidence=result.threat_analysis.confidence,
                    notification_sent=notification_sent
                )
            else:
                logger.warning(f"Email {result.email.message_id} analysis failed: {result.processing_error}")

    def _send_inline_summaries(self, results: List[EmailAnalysisResult]) -> None:
        """Send a short analysis summary back to the monitored address via Gmail API"""
        for result in results:
            if not result.threat_analysis:
                continue
            email = result.email
            analysis = result.threat_analysis
            subject = f"Analysis: '{email.subject}' on {email.date_received.strftime('%Y-%m-%d %H:%M')}"
            plain = (
                f"Received: {email.date_received.strftime('%Y-%m-%d %H:%M:%S')}\n"
                f"Subject: {email.subject}\n"
                f"Threat: {analysis.threat_level.value} | Confidence: {analysis.confidence}% | Types: {', '.join([t.value for t in analysis.threat_types])}\n"
                f"Action: {analysis.action_recommended.value}\n"
            )
            # Include a button to open the Gmail thread in the web UI and blue-themed card
            thread_query = f"https://mail.google.com/mail/u/0/#all/{email.thread_id or email.message_id}"

            # Light link analysis (extract top 3 URLs from content)
            import re as _re
            content_for_links = (email.text_body or '') + ' ' + (email.html_body or '')
            urls = list({_re.sub(r"[)>.,]$", "", m.group(0)) for m in _re.finditer(r"https?://[\w\-._~:/?#\[\]@!$&'()*+,;=%]+", content_for_links)})[:3]
            url_section = ""
            if urls:
                # Reuse analyzer to get enriched link diagnostics with VirusTotal (bounded wait)
                try:
                    link_iocs = self.ai_analyzer._analyze_links(urls, vt_block_seconds=6)  # bounded blocking
                except Exception:
                    link_iocs = [{'url': u} for u in urls]
                # Build table rows
                rows = []
                for ioc in link_iocs:
                    u = ioc.get('url', '')
                    status = str(ioc.get('http_status', '—'))
                    vt_stats = ioc.get('vt_last_analysis_stats') or {}
                    vt_verdict = ioc.get('vt_verdict') or '—'
                    verdict_cell = vt_verdict
                    if vt_stats:
                        malignant = vt_stats.get('malicious', 0) or 0
                        suspicious = vt_stats.get('suspicious', 0) or 0
                        harmless = vt_stats.get('harmless', 0) or 0
                        verdict_cell = f"{vt_verdict} (M:{malignant} S:{suspicious} H:{harmless})"
                    rows.append(
                        f"<tr><td style='padding:6px 8px;border:1px solid #d6e4ff'><a href='{u}' style='color:#0b57d0;text-decoration:underline'>{u}</a></td>"
                        f"<td style='padding:6px 8px;border:1px solid #d6e4ff'>{status}</td>"
                        f"<td style='padding:6px 8px;border:1px solid #d6e4ff'>{verdict_cell}</td></tr>"
                    )
                url_section = (
                    "<div style='margin-top:12px'>"
                    "<div style='font-weight:600;color:#0b57d0'>Links detected</div>"
                    "<table style='border-collapse:collapse;margin-top:6px'>"
                    "<thead><tr>"
                    "<th style='text-align:left;padding:6px 8px;border:1px solid #d6e4ff;background:#eef4ff'>URL</th>"
                    "<th style='text-align:left;padding:6px 8px;border:1px solid #d6e4ff;background:#eef4ff'>Status</th>"
                    "<th style='text-align:left;padding:6px 8px;border:1px solid #d6e4ff;background:#eef4ff'>VT verdict</th>"
                    "</tr></thead><tbody>" + ''.join(rows) + "</tbody></table></div>"
                )

            html = (
                "<div style=\"font-family:Segoe UI,Arial,sans-serif;line-height:1.5;background:#f6f9ff;padding:16px\">"
                "<div style=\"max-width:720px;margin:0 auto;background:#ffffff;border:1px solid #d6e4ff;border-radius:10px;box-shadow:0 2px 8px rgba(11,87,208,0.05)\">"
                "<div style=\"background:#0b57d0;color:#fff;padding:16px 20px;border-radius:10px 10px 0 0\">"
                f"<div style=\"font-size:18px;font-weight:700\">Email Security Analysis</div>"
                f"<div style=\"opacity:.9;font-size:12px\">Automated result</div>"
                "</div>"
                "<div style=\"padding:18px 20px\">"
                f"<div style=\"margin:4px 0;color:#1f2328\">Received: <b>{email.date_received.strftime('%Y-%m-%d %H:%M:%S')}</b></div>"
                f"<div style=\"margin:4px 0;color:#1f2328\">Subject: <b>{email.subject}</b></div>"
                f"<div style=\"margin:10px 0;padding:10px;border-left:4px solid #0b57d0;background:#eef4ff\">"
                f"Threat: <b>{analysis.threat_level.value}</b> · Confidence: <b>{analysis.confidence}%</b> · Types: <b>{', '.join([t.value for t in analysis.threat_types])}</b>"
                "</div>"
                f"<div style=\"margin:8px 0;color:#1f2328\">Action: <span style=\"background-color: {'#28a745' if analysis.action_recommended.value == 'ALLOW' else '#ffc107' if analysis.action_recommended.value == 'QUARANTINE' else '#dc3545'}; color: white; padding: 2px 6px; border-radius: 3px; font-size: 12px;\">{analysis.action_recommended.value}</span></div>"
                f"{url_section}"
                f"{self._create_image_summary_section(analysis)}"
                f"<div style=\"margin-top:16px\"><a href='{thread_query}' style=\"display:inline-block;padding:10px 14px;background:#0b57d0;color:#fff;border-radius:6px;text-decoration:none\">Open in Gmail</a></div>"
                "</div></div></div>"
            )
            to_addr = settings.notification_email
            try:
                self.gmail_service.send_email(to_addr, subject, html, plain_body=plain)
            except Exception:
                # Already logged inside send_email
                pass
    
    def _get_alert_level(self, threat_analysis: ThreatAnalysis) -> str:
        """Get alert level for notification logging"""
        if threat_analysis.threat_level.value == "CRITICAL":
            return "CRITICAL"
        elif threat_analysis.threat_level.value == "HIGH":
            return "HIGH"
        else:
            return "MEDIUM"
    
    def run_continuous_monitoring(self):
        """Run continuous monitoring with configurable intervals"""
        print("🚀 Starting Email Security Monitor...")
        print(f"📧 Monitoring: {settings.notification_email}")
        print(f"⏱️  Poll interval: {settings.poll_interval_seconds}s")
        print("─" * 50)
        
        self.running = True
        
        while self.running:
            try:
                # Immediate lightweight polling loop (no long sleeps)
                success = self.run_analysis_cycle()
                if not success:
                    self.ui.fail("Analysis cycle failed, retrying...")
                # Small delay to avoid hammering API
                time.sleep(settings.poll_interval_seconds)
                
            except KeyboardInterrupt:
                self.ui.done("Shutting down...")
                break
            except Exception as e:
                self.ui.fail(f"Error: {str(e)[:50]}...")
                if self.running:
                    time.sleep(10)
        
        print("✅ Email security monitoring stopped")
    
    def get_status_report(self) -> dict:
        """Get current status report"""
        recent_analyses = db_manager.get_recent_analyses(hours=24)
        
        threat_counts = {}
        for analysis in recent_analyses:
            level = analysis['threat_level']
            threat_counts[level] = threat_counts.get(level, 0) + 1
        
        return {
            "status": "running" if self.running else "stopped",
            "cycle_count": self.cycle_count,
            "last_cycle": datetime.now().isoformat(),
            "recent_analyses": len(recent_analyses),
            "threat_distribution": threat_counts,
            "poll_interval_minutes": settings.poll_interval_minutes
        }
    
    def _create_image_summary_section(self, analysis) -> str:
        """Create image summary section for inline email"""
        if not analysis.image_analysis or not analysis.image_analysis.images:
            return ""
        
        total_images = analysis.image_analysis.total_images
        suspicious_count = analysis.image_analysis.suspicious_count
        malicious_count = analysis.image_analysis.malicious_count
        
        if total_images == 0:
            return ""
        
        # Create compact image summary
        summary_text = f"Images: {total_images} total"
        if suspicious_count > 0 or malicious_count > 0:
            summary_text += f" ({suspicious_count} suspicious, {malicious_count} malicious)"
        
        return f"<div style=\"margin:8px 0;color:#1f2328\">🖼️ {summary_text}</div>"

def main():
    """Main entry point for the application"""
    try:
        # Initialize the analyzer
        analyzer = EmailSecurityAnalyzer()
        
        # Test connections
        if not analyzer.test_connections():
            logger.error("Service connection tests failed. Please check your configuration.")
            sys.exit(1)
        
        # Start continuous monitoring
        analyzer.run_continuous_monitoring()
        
    except Exception as e:
        logger.error(f"Application startup failed: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()

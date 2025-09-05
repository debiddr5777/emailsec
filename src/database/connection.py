import os
from datetime import datetime
from typing import List, Optional
from sqlalchemy import create_engine, Column, String, DateTime, Text, Integer, JSON, Boolean
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.exc import SQLAlchemyError
from loguru import logger
from src.config.settings import settings

Base = declarative_base()

class Email(Base):
    __tablename__ = "emails"
    
    message_id = Column(String(255), primary_key=True, index=True)
    subject = Column(String(500), nullable=False)
    sender = Column(String(255), nullable=False, index=True)
    recipient = Column(String(255), nullable=False)
    date_received = Column(DateTime, nullable=False, index=True)
    text_body = Column(Text)
    html_body = Column(Text)
    headers = Column(JSON)
    attachments = Column(JSON)
    processed_at = Column(DateTime, default=datetime.now)

class ThreatAnalysis(Base):
    __tablename__ = "threat_analyses"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    message_id = Column(String(255), nullable=False, index=True)
    threat_level = Column(String(50), nullable=False, index=True)
    threat_types = Column(JSON, nullable=False)
    confidence = Column(Integer, nullable=False)
    explanation = Column(Text, nullable=False)
    action_recommended = Column(String(50), nullable=False)
    analysis_timestamp = Column(DateTime, default=datetime.now, index=True)

class NotificationLog(Base):
    __tablename__ = "notification_logs"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    message_id = Column(String(255), nullable=False, index=True)
    threat_level = Column(String(50), nullable=False)
    notification_sent = Column(Boolean, default=False)
    notification_timestamp = Column(DateTime)
    alert_level = Column(String(50), nullable=False)

class DatabaseManager:
    def __init__(self):
        self.engine = None
        self.SessionLocal = None
        self._initialize_database()
    
    def _initialize_database(self):
        """Initialize database connection and create tables"""
        try:
            # Create logs directory if it doesn't exist
            os.makedirs(os.path.dirname(settings.log_file), exist_ok=True)
            
            self.engine = create_engine(
                settings.database_url,
                echo=False,
                pool_pre_ping=True,
                pool_recycle=3600
            )
            
            self.SessionLocal = sessionmaker(
                autocommit=False,
                autoflush=False,
                bind=self.engine
            )
            
            # Create all tables
            Base.metadata.create_all(bind=self.engine)
            logger.info("Database initialized successfully")
            
        except Exception as e:
            logger.error(f"Failed to initialize database: {e}")
            raise
    
    def get_session(self) -> Session:
        """Get a new database session"""
        return self.SessionLocal()
    
    def close_session(self, session: Session):
        """Close database session"""
        if session:
            session.close()
    
    def email_exists(self, message_id: str) -> bool:
        """Check if email already exists in database"""
        session = self.get_session()
        try:
            email = session.query(Email).filter(Email.message_id == message_id).first()
            return email is not None
        except SQLAlchemyError as e:
            logger.error(f"Database error checking email existence: {e}")
            return False
        finally:
            self.close_session(session)
    
    def save_email(self, email_data) -> bool:
        """Save email data to database"""
        session = self.get_session()
        try:
            email = Email(
                message_id=email_data.message_id,
                subject=email_data.subject,
                sender=email_data.sender,
                recipient=email_data.recipient,
                date_received=email_data.date_received,
                text_body=email_data.text_body,
                html_body=email_data.html_body,
                headers=email_data.headers,
                attachments=email_data.attachments,
                processed_at=datetime.now()
            )
            session.add(email)
            session.commit()
            logger.info(f"Email saved to database: {email_data.message_id}")
            return True
        except SQLAlchemyError as e:
            session.rollback()
            logger.error(f"Failed to save email to database: {e}")
            return False
        finally:
            self.close_session(session)
    
    def save_threat_analysis(self, threat_analysis) -> bool:
        """Save threat analysis to database"""
        session = self.get_session()
        try:
            analysis = ThreatAnalysis(
                message_id=threat_analysis.message_id,
                threat_level=threat_analysis.threat_level.value,
                threat_types=[t.value for t in threat_analysis.threat_types],
                confidence=threat_analysis.confidence,
                explanation=threat_analysis.explanation,
                action_recommended=threat_analysis.action_recommended.value,
                analysis_timestamp=threat_analysis.analysis_timestamp
            )
            session.add(analysis)
            session.commit()
            logger.info(f"Threat analysis saved: {threat_analysis.message_id}")
            return True
        except SQLAlchemyError as e:
            session.rollback()
            logger.error(f"Failed to save threat analysis: {e}")
            return False
        finally:
            self.close_session(session)
    
    def save_notification_log(self, message_id: str, threat_level: str, alert_level: str, sent: bool = False) -> bool:
        """Save notification log entry"""
        session = self.get_session()
        try:
            log_entry = NotificationLog(
                message_id=message_id,
                threat_level=threat_level,
                alert_level=alert_level,
                notification_sent=sent,
                notification_timestamp=datetime.now() if sent else None
            )
            session.add(log_entry)
            session.commit()
            return True
        except SQLAlchemyError as e:
            session.rollback()
            logger.error(f"Failed to save notification log: {e}")
            return False
        finally:
            self.close_session(session)
    
    def get_recent_analyses(self, hours: int = 24) -> List[dict]:
        """Get recent threat analyses for reporting"""
        session = self.get_session()
        try:
            from datetime import timedelta
            cutoff_time = datetime.now() - timedelta(hours=hours)
            
            analyses = session.query(ThreatAnalysis).filter(
                ThreatAnalysis.analysis_timestamp >= cutoff_time
            ).order_by(ThreatAnalysis.analysis_timestamp.desc()).all()
            
            return [
                {
                    "message_id": analysis.message_id,
                    "threat_level": analysis.threat_level,
                    "threat_types": analysis.threat_types,
                    "confidence": analysis.confidence,
                    "action_recommended": analysis.action_recommended,
                    "analysis_timestamp": analysis.analysis_timestamp
                }
                for analysis in analyses
            ]
        except SQLAlchemyError as e:
            logger.error(f"Failed to get recent analyses: {e}")
            return []
        finally:
            self.close_session(session)

# Global database manager instance
db_manager = DatabaseManager()

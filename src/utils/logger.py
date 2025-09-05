import os
import sys
from loguru import logger
from src.config.settings import settings

def setup_logging():
    """Configure loguru logging with file rotation and console output"""
    
    # Remove default logger
    logger.remove()
    
    # Create logs directory if it doesn't exist
    os.makedirs(os.path.dirname(settings.log_file), exist_ok=True)
    
    # Console logging with colors
    logger.add(
        sys.stdout,
        format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <level>{level: <8}</level> | <cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> - <level>{message}</level>",
        level=settings.log_level,
        colorize=True
    )
    
    # File logging with rotation
    logger.add(
        settings.log_file,
        format="{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {name}:{function}:{line} - {message}",
        level=settings.log_level,
        rotation=settings.log_rotation,
        retention=settings.log_retention,
        compression="zip",
        backtrace=True,
        diagnose=True
    )
    
    # Security events log (separate file for threat-related events)
    security_log_file = settings.log_file.replace('.log', '_security.log')
    logger.add(
        security_log_file,
        format="{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {name}:{function}:{line} - {message}",
        level="INFO",
        rotation=settings.log_rotation,
        retention=settings.log_retention,
        compression="zip",
        filter=lambda record: "threat" in record["message"].lower() or "security" in record["message"].lower(),
        backtrace=True,
        diagnose=True
    )
    
    # Error log (separate file for errors only)
    error_log_file = settings.log_file.replace('.log', '_errors.log')
    logger.add(
        error_log_file,
        format="{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {name}:{function}:{line} - {message}",
        level="ERROR",
        rotation=settings.log_rotation,
        retention=settings.log_retention,
        compression="zip",
        backtrace=True,
        diagnose=True
    )
    
    logger.info("Logging system initialized")
    logger.info(f"Log level: {settings.log_level}")
    logger.info(f"Log file: {settings.log_file}")
    logger.info(f"Rotation: {settings.log_rotation}")
    logger.info(f"Retention: {settings.log_retention}")

def log_performance_metric(operation: str, duration: float, success: bool = True, **kwargs):
    """Log performance metrics for monitoring"""
    status = "SUCCESS" if success else "FAILED"
    logger.info(f"PERFORMANCE | {operation} | {duration:.3f}s | {status} | {kwargs}")

def log_security_event(event_type: str, message_id: str, threat_level: str, **kwargs):
    """Log security-related events"""
    logger.warning(f"SECURITY | {event_type} | {message_id} | {threat_level} | {kwargs}")

def log_api_call(service: str, endpoint: str, duration: float, status_code: int = None, **kwargs):
    """Log API call metrics"""
    logger.info(f"API_CALL | {service} | {endpoint} | {duration:.3f}s | {status_code} | {kwargs}")

# Initialize logging when module is imported
setup_logging()

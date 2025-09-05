#!/usr/bin/env python3
"""
Database initialization script for Email Security Analyzer
"""

import sys
import os

# Add src directory to Python path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

def init_database():
    """Initialize the database and create tables"""
    try:
        print("🗄️ Initializing Email Security Analyzer Database...")
        
        # Import database manager
        from src.database.connection import db_manager
        
        print("✓ Database connection established")
        print("✓ Tables created successfully")
        
        # Test database operations
        session = db_manager.get_session()
        try:
            # Test that we can query the database
            from src.database.connection import Email, ThreatAnalysis, NotificationLog
            
            # Check if tables exist by trying to query them
            email_count = session.query(Email).count()
            analysis_count = session.query(ThreatAnalysis).count()
            log_count = session.query(NotificationLog).count()
            
            print(f"✓ Database tables verified:")
            print(f"  - emails table: {email_count} records")
            print(f"  - threat_analyses table: {analysis_count} records")
            print(f"  - notification_logs table: {log_count} records")
            
        finally:
            db_manager.close_session(session)
        
        print("\n🎉 Database initialization completed successfully!")
        print(f"Database file: {db_manager.engine.url.database}")
        
        return True
        
    except Exception as e:
        print(f"❌ Database initialization failed: {e}")
        return False

def show_database_info():
    """Show database information"""
    try:
        from src.database.connection import db_manager
        
        print("\n📊 Database Information:")
        print(f"Database URL: {db_manager.engine.url}")
        print(f"Database file: {db_manager.engine.url.database}")
        
        # Check if database file exists
        db_file = db_manager.engine.url.database
        if os.path.exists(db_file):
            file_size = os.path.getsize(db_file)
            print(f"Database size: {file_size:,} bytes")
        else:
            print("Database file does not exist yet")
            
    except Exception as e:
        print(f"❌ Error getting database info: {e}")

def main():
    """Main function"""
    print("🗄️ Email Security Analyzer - Database Initialization")
    print("=" * 60)
    
    # Show database info
    show_database_info()
    
    # Initialize database
    if init_database():
        print("\n✅ Database is ready for use!")
        print("\nYou can now:")
        print("1. Configure your .env file with API credentials")
        print("2. Run the application: python run.py")
    else:
        print("\n❌ Database initialization failed!")
        sys.exit(1)

if __name__ == "__main__":
    main()

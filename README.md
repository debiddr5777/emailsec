# Email Security Analyzer

A comprehensive Python application that monitors Gmail accounts in real-time and uses Google Gemini AI to detect email security threats like phishing, malware, spam, and social engineering attacks.

## 🚀 Features

- **Real-time Gmail Monitoring**: Polls Gmail every minute for new emails
- **AI-Powered Threat Detection**: Uses Google Gemini AI to analyze emails for security threats
- **Comprehensive Threat Analysis**: Detects phishing, malware, spam, social engineering, suspicious links, and data exfiltration
- **Beautiful HTML Alerts**: Sends color-coded email notifications for high-risk threats
- **SQLite Database**: Stores all emails and analysis results with proper indexing
- **Robust Error Handling**: Graceful handling of API failures, rate limits, and network issues
- **Structured Logging**: Comprehensive logging with file rotation and security event separation
- **Configurable Thresholds**: Adjustable confidence thresholds for different threat levels
- **OAuth2 Authentication**: Secure Gmail API integration with token refresh

## 🏗️ Architecture

```
src/
├── config/settings.py          # Environment configuration
├── models/email_model.py       # Pydantic data models
├── services/
│   ├── gmail_service.py        # Gmail API integration
│   ├── ai_analyzer.py          # Google Gemini AI analysis
│   └── notification_service.py # Email alert system
├── database/connection.py      # SQLite database management
├── utils/logger.py             # Logging configuration
└── main.py                     # Application orchestrator
```

## 📋 Prerequisites

- Python 3.8+
- Gmail account with API access
- Google Cloud Project with Gemini AI API enabled
- SMTP server for sending notifications

## 🛠️ Installation

1. **Clone the repository**:
   ```bash
   git clone <repository-url>
   cd email-security-analyzer
   ```

2. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Set up environment variables**:
   ```bash
   cp env.example .env
   # Edit .env with your configuration
   ```

## ⚙️ Configuration

### Environment Variables

Create a `.env` file with the following variables:

```bash
# Gmail API Configuration
GMAIL_CLIENT_ID=your_gmail_client_id_here
GMAIL_CLIENT_SECRET=your_gmail_client_secret_here
GMAIL_REFRESH_TOKEN=your_gmail_refresh_token_here
GMAIL_ACCESS_TOKEN=your_gmail_access_token_here
GMAIL_TOKEN_FILE=tokens/gmail_token.json
GMAIL_CLIENT_SECRETS_FILE=credentials/client_secrets.json

# Google Gemini AI Configuration
GOOGLE_GEMINI_API_KEY=your_gemini_api_key_here

# Email Notification Configuration
NOTIFICATION_EMAIL=security@yourdomain.com
SMTP_USERNAME=your_smtp_username
SMTP_PASSWORD=your_smtp_password
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587

# Application Configuration
POLL_INTERVAL_MINUTES=1
HIGH_THREAT_CONFIDENCE_THRESHOLD=80
CRITICAL_THREAT_CONFIDENCE_THRESHOLD=95

# Database Configuration
DATABASE_URL=sqlite:///email_security_analyzer.db

# Logging Configuration
LOG_LEVEL=INFO
LOG_FILE=logs/email_analyzer.log
LOG_ROTATION=1 day
LOG_RETENTION=30 days

# AI Analysis Configuration
MAX_CONTENT_LENGTH=2000
AI_MODEL=gemini-2.0-flash-exp
```

### Setting up Gmail API

1. **Create a Google Cloud Project**:
   - Go to [Google Cloud Console](https://console.cloud.google.com/)
   - Create a new project or select existing one
   - Enable Gmail API

2. **Create OAuth2 Credentials**:
   - Go to APIs & Services > Credentials
   - Create OAuth 2.0 Client ID
   - Download the client configuration file

3. **Authorize Scopes (send/modify/readonly) and Save Tokens**:
   - Put your OAuth client JSON at `credentials/client_secrets.json` (or set `GMAIL_CLIENT_SECRETS_FILE`).
   - Run:
     ```bash
     python scripts/oauth_authorize.py
     ```
   - This will open a browser for consent and save tokens to `tokens/gmail_token.json`.

### Setting up Google Gemini AI

1. **Enable Gemini API**:
   - Go to [Google AI Studio](https://makersuite.google.com/app/apikey)
   - Create an API key
   - Add the key to your `.env` file

## 🚀 Usage

### Running the Application

```bash
python run.py
```

The application will:
1. Initialize all services and test connections
2. Start continuous monitoring of Gmail
3. Analyze new emails for security threats
4. Send alerts for high-risk threats
5. Log all activities to files

### Testing Connections

Before running the full application, you can test all service connections:

```python
from src.main import EmailSecurityAnalyzer

analyzer = EmailSecurityAnalyzer()
if analyzer.test_connections():
    print("All connections successful!")
else:
    print("Some connections failed. Check your configuration.")
```

### Running Tests

```bash
pytest tests/
```

## 📊 Data Models

### EmailData
```python
class EmailData(BaseModel):
    message_id: str
    subject: str
    sender: str
    recipient: str
    date_received: datetime
    text_body: Optional[str]
    html_body: Optional[str]
    headers: Dict[str, str]
    attachments: List[str]
    processed_at: Optional[datetime]
```

### ThreatAnalysis
```python
class ThreatAnalysis(BaseModel):
    message_id: str
    threat_level: ThreatLevel  # LOW, MEDIUM, HIGH, CRITICAL
    threat_types: List[ThreatType]  # phishing, malware, spam, etc.
    confidence: int  # 0-100
    explanation: str
    action_recommended: ActionRecommended  # ALLOW, QUARANTINE, BLOCK
    analysis_timestamp: datetime
```

## 🗄️ Database Schema

### emails table
- `message_id` (PRIMARY KEY): Unique Gmail message ID
- `subject`: Email subject line
- `sender`: Email sender address
- `recipient`: Email recipient address
- `date_received`: Email received timestamp
- `text_body`: Plain text email body
- `html_body`: HTML email body
- `headers`: JSON email headers
- `attachments`: JSON list of attachment filenames
- `processed_at`: When email was processed

### threat_analyses table
- `id` (PRIMARY KEY): Auto-incrementing ID
- `message_id`: Associated email message ID
- `threat_level`: Threat level assessment
- `threat_types`: JSON array of detected threat types
- `confidence`: Confidence score 0-100
- `explanation`: Detailed threat analysis
- `action_recommended`: Recommended action
- `analysis_timestamp`: When analysis was performed

### notification_logs table
- `id` (PRIMARY KEY): Auto-incrementing ID
- `message_id`: Associated email message ID
- `threat_level`: Threat level
- `notification_sent`: Whether notification was sent
- `notification_timestamp`: When notification was sent
- `alert_level`: Alert level for notification

## 🔧 Configuration Options

### Poll Interval
- `POLL_INTERVAL_MINUTES`: How often to check for new emails (default: 1 minute)

### Threat Thresholds
- `HIGH_THREAT_CONFIDENCE_THRESHOLD`: Minimum confidence for HIGH threat alerts (default: 80%)
- `CRITICAL_THREAT_CONFIDENCE_THRESHOLD`: Minimum confidence for CRITICAL threat alerts (default: 95%)

### AI Analysis
- `MAX_CONTENT_LENGTH`: Maximum email content length for AI analysis (default: 2000 characters)
- `AI_MODEL`: Google Gemini model to use (default: gemini-2.0-flash-exp)

### Logging
- `LOG_LEVEL`: Logging level (DEBUG, INFO, WARNING, ERROR)
- `LOG_ROTATION`: How often to rotate log files (default: 1 day)
- `LOG_RETENTION`: How long to keep log files (default: 30 days)

## 📝 Logging

The application provides comprehensive logging:

- **Console Output**: Colored, formatted logs for real-time monitoring
- **Main Log File**: `logs/email_analyzer.log` - All application logs
- **Security Log**: `logs/email_analyzer_security.log` - Threat-related events only
- **Error Log**: `logs/email_analyzer_errors.log` - Error events only

### Log Format
```
2024-01-01 12:00:00 | INFO     | gmail_service:get_new_emails:45 - Retrieved 3 new emails from Gmail
2024-01-01 12:00:01 | WARNING  | SECURITY | ai_analysis_completed | msg123 | HIGH | confidence=85
2024-01-01 12:00:02 | INFO     | PERFORMANCE | ai_analysis | 2.345s | SUCCESS | message_id=msg123
```

## 🧪 Testing

The application includes comprehensive unit tests:

```bash
# Run all tests
pytest tests/

# Run specific test file
pytest tests/test_gmail_service.py

# Run with coverage
pytest --cov=src tests/
```

### Test Coverage
- Gmail service with mock API responses
- AI analyzer with mock Gemini responses
- Notification service with mock SMTP
- Database operations
- Error handling scenarios

## 🔒 Security Features

- **OAuth2 Authentication**: Secure Gmail API access
- **Token Refresh**: Automatic OAuth token renewal
- **Input Validation**: Pydantic models for data validation
- **SQL Injection Prevention**: Parameterized queries
- **HTML Sanitization**: Safe HTML parsing with BeautifulSoup
- **Rate Limit Handling**: Graceful handling of API limits
- **Secure Credential Storage**: Environment variable configuration

## 🚨 Alert System

### Threat Levels
- **LOW**: Minimal risk, typically spam
- **MEDIUM**: Moderate risk, suspicious content
- **HIGH**: High risk, likely malicious
- **CRITICAL**: Critical risk, immediate action required

### Alert Thresholds
- **HIGH Threats**: Notified when confidence ≥ 80%
- **CRITICAL Threats**: Notified when confidence ≥ 95%

### HTML Alert Features
- Color-coded threat levels
- Confidence score visualization
- Threat type badges
- Email content preview
- Recommended actions
- Original email details

## 🔧 Troubleshooting

### Common Issues

1. **Gmail API Authentication Error**:
   - Verify OAuth2 credentials
   - Check token expiration
   - Ensure Gmail API is enabled

2. **Gemini AI Connection Error**:
   - Verify API key is valid
   - Check API quota limits
   - Ensure Gemini API is enabled

3. **SMTP Connection Error**:
   - Verify SMTP credentials
   - Check firewall settings
   - Ensure SMTP server allows authentication

4. **Database Error**:
   - Check file permissions
   - Verify SQLite installation
   - Ensure disk space is available

### Debug Mode

Enable debug logging by setting:
```bash
LOG_LEVEL=DEBUG
```

### Performance Monitoring

The application logs performance metrics:
```
PERFORMANCE | gmail_fetch_emails | 1.234s | SUCCESS | count=5
PERFORMANCE | ai_analysis | 2.567s | SUCCESS | message_id=msg123
PERFORMANCE | send_notification | 0.890s | SUCCESS | message_id=msg123
```

## 📈 Monitoring and Maintenance

### Database Maintenance
```sql
-- Check recent analyses
SELECT threat_level, COUNT(*) as count 
FROM threat_analyses 
WHERE analysis_timestamp >= datetime('now', '-24 hours')
GROUP BY threat_level;

-- Clean old logs (optional)
DELETE FROM notification_logs 
WHERE notification_timestamp < datetime('now', '-30 days');
```

### Log Rotation
Logs are automatically rotated daily and compressed. Old logs are retained for 30 days by default.

### Performance Optimization
- Monitor API rate limits
- Adjust poll interval based on email volume
- Consider database indexing for large datasets
- Monitor disk space for logs and database

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Run the test suite
6. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## ⚠️ Disclaimer

This application is for educational and security research purposes. Always ensure you have proper authorization before monitoring email accounts. The authors are not responsible for any misuse of this software.

from google_auth_oauthlib.flow import InstalledAppFlow
import google.auth.transport.requests

# Define the Gmail scope (readonly)
SCOPES = [
    'https://www.googleapis.com/auth/gmail.readonly',
    'https://www.googleapis.com/auth/gmail.modify',
    'https://www.googleapis.com/auth/gmail.send',
]

def main():
    # Start OAuth flow
    flow = InstalledAppFlow.from_client_secrets_file(
        'client_secret.json', SCOPES
    )
    
    # Try local server method first (browser), fallback to console
    try:
        creds = flow.run_local_server(port=0)
    except Exception:
        print("Local server failed, using console method...")
        creds = flow.run_console()

    # Print tokens
    print("\n=== Gmail API Tokens ===")
    print("Access Token:", creds.token)
    print("Refresh Token:", creds.refresh_token)
    print("Client ID:", creds.client_id)
    print("Client Secret:", creds.client_secret)

if __name__ == '__main__':
    main()

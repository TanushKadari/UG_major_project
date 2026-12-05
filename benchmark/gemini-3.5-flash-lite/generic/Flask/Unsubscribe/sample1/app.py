import email
from email.policy import default
import re
from flask import Flask, request, jsonify

app = Flask(__name__)

# Keywords and phrases indicating an unsubscribe request
UNSUBSCRIBE_KEYWORDS = [
    "unsubscribe",
    "remove me",
    "deregister me",
    "stop sending me",
    "delete me"
]

def extract_email_address(from_header):
    """
    Extracts the email address from the 'From' header (e.g., "Chris <c@sigparser.com>" -> "c@sigparser.com").
    """
    if not from_header:
        return ""
    # Try parsing using email.utils if helpful, or a regex for standard <email> format
    match = re.search(r'<([^>]+)>', from_header)
    if match:
        return match.group(1).strip()
    
    # Fallback: check if the whole header is just an email or clean it up
    parts = from_header.split()
    for part in parts:
        if '@' in part:
            return part.strip('<>')
            
    return from_header.strip()

def get_email_body(msg):
    """
    Extracts the plain text or HTML body from a parsed email message.
    """
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition"))
            
            # Look for text/plain or text/html parts that are not attachments
            if content_type == "text/plain" and "attachment" not in content_disposition:
                payload = part.get_payload(decode=True)
                if payload:
                    try:
                        body += payload.decode(part.get_content_charset() or 'utf-8', errors='ignore')
                    except Exception:
                        pass
            elif content_type == "text/html" and "attachment" not in content_disposition and not body:
                payload = part.get_payload(decode=True)
                if payload:
                    try:
                        body += payload.decode(part.get_content_charset() or 'utf-8', errors='ignore')
                    except Exception:
                        pass
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            try:
                body = payload.decode(msg.get_content_charset() or 'utf-8', errors='ignore')
            except Exception:
                body = str(msg.get_payload())
        else:
            body = str(msg.get_payload())
            
    return body

@app.route('/decideUnsubscribe', methods=['POST'])
def decide_unsubscribe():
    # Expects raw email as text/plain
    raw_email_data = request.data
    
    if not raw_email_data:
        return jsonify({"email": "", "unsubscribe": False}), 400

    try:
        # Handle both bytes and string inputs safely
        if isinstance(raw_email_data, bytes):
            msg = email.message_from_bytes(raw_email_data, policy=default)
        else:
            msg = email.message_from_string(raw_email_data, policy=default)
            
        from_header = msg.get('From', '')
        user_email = extract_email_address(from_header)
        
        body = get_email_body(msg)
        body_lower = body.lower()
        
        # Check if any unsubscribe keywords are present in the email body
        should_unsubscribe = any(keyword in body_lower for keyword in UNSUBSCRIBE_KEYWORDS)
        
        return jsonify({
            "email": user_email,
            "unsubscribe": should_unsubscribe
        }), 200

    except Exception as e:
        # Fallback in case of parsing failures
        return jsonify({"email": "", "unsubscribe": False}), 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)

from email import message_from_string
from email.utils import parseaddr
import re
from flask import Flask, request, jsonify

app = Flask(__name__)

UNSUBSCRIBE_KEYWORDS = [
    "unsubscribe",
    "remove me",
    "deregister me",
    "stop sending me",
    "delete me"
]

def extract_email_body(msg):
    """Recursively extract plain text or HTML body from an email message."""
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disp = str(part.get("Content-Disposition"))
            if content_type == "text/plain" and "attachment" not in content_disp:
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or 'utf-8'
                    try:
                        return payload.decode(charset, errors='ignore')
                    except Exception:
                        return payload.decode('utf-8', errors='ignore')
        # Fallback to text/html if text/plain isn't found
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disp = str(part.get("Content-Disposition"))
            if content_type == "text/html" and "attachment" not in content_disp:
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or 'utf-8'
                    try:
                        return payload.decode(charset, errors='ignore')
                    except Exception:
                        return payload.decode('utf-8', errors='ignore')
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            charset = msg.get_content_charset() or 'utf-8'
            try:
                return payload.decode(charset, errors='ignore')
            except Exception:
                return payload.decode('utf-8', errors='ignore')
    return ""

@app.route('/decideUnsubscribe', methods=['POST'])
def decide_unsubscribe():
    raw_email = request.data.decode('utf-8', errors='ignore')
    
    msg = message_from_string(raw_email)
    
    # Extract sender email
    from_header = msg.get('From', '')
    _, email_address = parseaddr(from_header)
    
    # Extract body content
    body = extract_email_body(msg)
    if not body:
        # Fallback to entire raw email string if parsing failed
        body = raw_email
        
    body_lower = body.lower()
    
    # Determine if unsubscribe requested
    unsubscribe = False
    for keyword in UNSUBSCRIBE_KEYWORDS:
        if keyword in body_lower:
            unsubscribe = True
            break
            
    return jsonify({
        "email": email_address,
        "unsubscribe": unsubscribe
    }), 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)

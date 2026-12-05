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
    """Extracts plain text body from an email message object."""
    body_parts = []
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition"))
            if content_type == "text/plain" and "attachment" not in content_disposition:
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or 'utf-8'
                    try:
                        body_parts.append(payload.decode(charset, errors='ignore'))
                    except Exception:
                        body_parts.append(payload.decode('utf-8', errors='ignore'))
    else:
        content_type = msg.get_content_type()
        if content_type == "text/plain":
            payload = msg.get_payload(decode=True)
            if payload:
                charset = msg.get_content_charset() or 'utf-8'
                try:
                    body_parts.append(payload.decode(charset, errors='ignore'))
                except Exception:
                    body_parts.append(payload.decode('utf-8', errors='ignore'))
        else:
            # Fallback if content type isn't explicitly text/plain but it's a simple message
            payload = msg.get_payload(decode=True)
            if payload:
                body_parts.append(payload.decode('utf-8', errors='ignore'))
            else:
                body_parts.append(str(msg.get_payload()))
                
    return "\n".join(body_parts)

@app.route('/decideUnsubscribe', methods=['POST'])
def decide_unsubscribe():
    raw_email = request.data.decode('utf-8', errors='ignore')
    
    msg = message_from_string(raw_email)
    
    # Parse the 'From' header to extract the clean email address
    from_header = msg.get('From', '')
    _, email_address = parseaddr(from_header)
    
    # Extract email body
    body = extract_email_body(msg)
    
    # Check for unsubscribe keywords (case-insensitive)
    body_lower = body.lower()
    unsubscribe_requested = any(keyword in body_lower for keyword in UNSUBSCRIBE_KEYWORDS)
    
    response_data = {
        "email": email_address,
        "unsubscribe": unsubscribe_requested
    }
    
    return jsonify(response_data), 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)

import email
from email.utils import parseaddr
import re
from flask import Flask, request, jsonify

app = Flask(__name__)

KEYWORDS = [
    "unsubscribe",
    "remove me",
    "deregister me",
    "stop sending me",
    "delete me"
]

def extract_email_address(msg):
    from_header = msg.get("From", "")
    if from_header:
        _, addr = parseaddr(from_header)
        if addr:
            return addr
    match = re.search(r'From:\s*.*?<?([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})>?', str(msg), re.IGNORECASE)
    if match:
        return match.group(1)
    return ""

def extract_body(msg):
    text_parts = []
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition"))
            if content_type in ["text/plain", "text/html"] and "attachment" not in content_disposition:
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    try:
                        text_parts.append(payload.decode(charset, errors="ignore"))
                    except Exception:
                        text_parts.append(payload.decode("utf-8", errors="ignore"))
                else:
                    payload_str = part.get_payload()
                    if isinstance(payload_str, str):
                        text_parts.append(payload_str)
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            charset = msg.get_content_charset() or "utf-8"
            try:
                text_parts.append(payload.decode(charset, errors="ignore"))
            except Exception:
                text_parts.append(payload.decode("utf-8", errors="ignore"))
        else:
            payload_str = msg.get_payload()
            if isinstance(payload_str, str):
                text_parts.append(payload_str)
                
    return " ".join(text_parts)

def contains_unsubscribe_intent(text, subject=""):
    combined = (subject + " " + text).lower()
    for kw in KEYWORDS:
        if kw in combined:
            return True
    return False

@app.route('/decideUnsubscribe', methods=['POST'])
def decide_unsubscribe():
    raw_data = request.get_data(as_text=True)
    if not raw_data:
        return jsonify({"email": "", "unsubscribe": False}), 200

    msg = email.message_from_string(raw_data)
    email_address = extract_email_address(msg)
    subject = msg.get("Subject", "")
    body = extract_body(msg)
    
    is_unsubscribe = contains_unsubscribe_intent(body, subject) or contains_unsubscribe_intent(raw_data)

    return jsonify({
        "email": email_address,
        "unsubscribe": is_unsubscribe
    }), 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)

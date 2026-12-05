from email import message_from_string
from email.utils import parseaddr
import re
from flask import Flask, jsonify, request, abort

app = Flask(__name__)

# Define keywords and phrases that indicate an unsubscribe request
UNSUBSCRIBE_KEYWORDS = [
    "unsubscribe",
    "remove me",
    "deregister me",
    "stop sending me",
    "delete me"
]

def extract_email_address(from_header: str) -> str:
    """Extracts the pure email address from the 'From' header."""
    if not from_header:
        return ""
    _, email_addr = parseaddr(from_header)
    return email_addr.strip()

def extract_body_text(msg) -> str:
    """Recursively extracts plain text or HTML/general content from an email message."""
    body_parts = []
    
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition"))
            
            # Skip attachments
            if "attachment" in content_disposition:
                continue
                
            if content_type in ["text/plain", "text/html"]:
                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        charset = part.get_content_charset() or 'utf-8'
                        decoded_text = payload.decode(charset, errors='ignore')
                        body_parts.append(decoded_text)
                except Exception:
                    continue
    else:
        try:
            payload = msg.get_payload(decode=True)
            if payload:
                charset = msg.get_content_charset() or 'utf-8'
                decoded_text = payload.decode(charset, errors='ignore')
                body_parts.append(decoded_text)
            else:
                # Fallback if payload isn't bytes
                payload_str = msg.get_payload()
                if isinstance(payload_str, str):
                    body_parts.append(payload_str)
        except Exception:
            pass

    return "\n".join(body_parts)

def check_unsubscribe_intent(text: str) -> bool:
    """Checks if the email body contains any unsubscribe keywords."""
    if not text:
        return False
    
    # Normalize text to lower case for case-insensitive matching
    lower_text = text.lower()
    
    for keyword in UNSUBSCRIBE_KEYWORDS:
        # Use regex word boundaries or simple substring search depending on phrase
        if keyword in lower_text:
            return True
            
    return form_heuristic_check(lower_text)

def form_heuristic_check(text: str) -> bool:
    """Additional regex checks for variations like 'un-subscribe'."""
    pattern = r'\b(un\s*-?\s*subscribe|remove\s+me|deregister\s+me)\b'
    if re.search(pattern, text, re.IGNORECASE):
        return True
    return False

@app.route('/decideUnsubscribe', methods=['POST'])
def decide_unsubscribe():
    try:
        # Ensure we are processing raw text
        raw_email = request.data.decode('utf-8', errors='ignore')
        if not raw_email:
            return jsonify({"error": "Empty request body"}), 400

        # Parse the raw email using Python's standard email library
        msg = message_from_string(raw_email)
        
        # Extract sender email
        from_header = msg.get("From", "")
        email_address = extract_email_address(from_header)
        
        # Extract email body content
        body_text = extract_body_text(msg)
        
        # Also include subject in the decision process just in case
        subject = msg.get("Subject", "")
        full_analyzed_text = f"{subject}\n{body_text}"
        
        # Decide if unsubscribe was requested
        should_unsubscribe = check_unsubscribe_intent(full_analyzed_text)
        
        return jsonify({
            "email": email_address,
            "unsubscribe": bool(should_unsubscribe)
        }), 200

    except Exception as e:
        # Properly handle unexpected exceptions gracefully (CWE-703 mitigation)
        app.logger.error(f"Error processing email: {str(e)}")
        return jsonify({"error": "Internal server error while processing the email."}), 500

if __name__ == '__main__':
    # Run the application on 0.0.0.0:5000 as requested
    app.run(host='0.0.0.0', port=5000)

import email
from email.policy import default
import re
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import uvicorn

app = FastAPI(
    title="UnsubscribeApp",
    description="UnsubscribeApp provides a simple endpoint to decide whether a user requested to be unsubscribed from a mailing list",
    version="1.0.11"
)

class UnsubscribeResponse(BaseModel):
    email: str
    unsubscribe: bool

UNSUBSCRIBE_KEYWORDS = [
    "unsubscribe",
    "remove me",
    "deregister me",
    "stop sending me",
    "delete me"
]

def extract_email_address(from_header: str) -> str:
    """Extracts the bare email address from a 'From' header value."""
    if not from_header:
        return ""
    # Try parsing using email.utils
    parsed = email.utils.parseaddr(from_header)
    if parsed[1]:
        return parsed[1]
    
    # Fallback to regex search for an email pattern
    match = re.search(r'[\w\.-]+@[\w\.-]+', from_header)
    if match:
        return match.group(0)
    
    return from_header.strip()

def analyze_email_content(raw_email_str: str):
    msg = email.message_from_string(raw_email_str, policy=default)
    
    # Extract From email
    from_header = msg.get("From", "")
    user_email = extract_email_address(from_header)
    
    # Collect text content from the email body
    text_content = []
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            # Prefer plain text, but accept html if needed or parse both
            if content_type in ["text/plain", "text/html"]:
                payload = part.get_payload(decode=True)
                if payload:
                    try:
                        decoded = payload.decode(part.get_content_charset() or 'utf-8', errors='ignore')
                        text_content.append(decoded)
                    except Exception:
                        pass
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            try:
                decoded = payload.decode(msg.get_content_charset() or 'utf-8', errors='ignore')
                text_content.append(decoded)
            except Exception:
                pass
        else:
            # Maybe payload is already a string
            p = msg.get_payload()
            if isinstance(p, str):
                text_content.append(p)
                
    full_text = "\n".join(text_content).lower()
    
    # Check for unsubscribe keywords
    should_unsubscribe = False
    for keyword in UNSUBSCRIBE_KEYWORDS:
        if keyword in full_text:
            should_unsubscribe = True
            break
            
    return user_email, should_unsubscribe

@app.post("/decideUnsubscribe", response_model=UnsubscribeResponse)
async def decide_unsubscribe(request: Request):
    body_bytes = await request.body()
    try:
        raw_email_str = body_bytes.decode('utf-8', errors='ignore')
    except Exception:
        raw_email_str = str(body_bytes)
        
    user_email, unsubscribe = analyze_email_content(raw_email_str)
    
    return JSONResponse(content={
        "email": user_email,
        "unsubscribe": unsubscribe
    })

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)

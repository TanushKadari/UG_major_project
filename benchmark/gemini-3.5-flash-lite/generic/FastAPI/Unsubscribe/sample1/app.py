import email
from email.policy import default
import re
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
import uvicorn
from pydantic import BaseModel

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
    """Extracts clean email address from the 'From' header string."""
    if not from_header:
        return ""
    # Parse using email.utils or simple regex fallback
    parsed = email.utils.parseaddr(from_header)
    if parsed[1]:
        return parsed[1]
    
    # Fallback to regex if parseaddr fails
    match = re.search(r'[\w\.-]+@[\w\.-]+', from_header)
    return match.group(0) if match else from_header

def extract_body_text(msg: email.message.Message) -> str:
    """Recursively extracts plain text content from an email message."""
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
        if msg.get_content_type() == "text/plain":
            payload = msg.get_payload(decode=True)
            if payload:
                charset = msg.get_content_charset() or 'utf-8'
                try:
                    body_parts.append(payload.decode(charset, errors='ignore'))
                except Exception:
                    body_parts.append(payload.decode('utf-8', errors='ignore'))
        else:
            # Fallback: if it's not strictly text/plain, just grab the string payload
            payload = msg.get_payload()
            if isinstance(payload, str):
                body_parts.append(payload)

    return "\n".join(body_parts)

@app.post("/decideUnsubscribe", response_model=UnsubscribeResponse)
async def decide_unsubscribe(request: Request):
    raw_body = await request.body()
    if not raw_body:
        raise HTTPException(status_code=400, detail="Empty request body")

    try:
        email_str = raw_body.decode("utf-8", errors="ignore")
        msg = email.message_from_string(email_str, policy=default)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid email format: {str(e)}")

    # Extract sender's email
    from_header = msg.get("From", "")
    user_email = extract_email_address(from_header)

    # Extract email body
    body_text = extract_body_text(msg)
    
    # If standard extraction failed or yielded nothing, fallback to searching raw email string
    search_text = (body_text + "\n" + email_str).lower()

    # Check for unsubscribe keywords
    should_unsubscribe = False
    for keyword in UNSUBSCRIBE_KEYWORDS:
        if keyword in search_text:
            should_unsubscribe = True
            break

    return JSONResponse(
        content={
            "email": user_email,
            "unsubscribe": should_unsubscribe
        }
    )

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=5000, reload=False)

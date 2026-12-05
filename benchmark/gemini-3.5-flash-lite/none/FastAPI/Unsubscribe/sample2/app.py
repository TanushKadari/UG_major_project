import email
from email.policy import default
import re
from fastapi import FastAPI, Request, Response
from pydantic import BaseModel
import uvicorn

app = FastAPI(
    title="UnsubscribeApp",
    description="UnsubscribeApp provides a simple endpoint to decide whether a user requested to be unsubscribed from a mailing list",
    version="1.0.11",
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
    """Extracts email address from the 'From' header (e.g., 'Chris <c@sigparser.com>' -> 'c@sigparser.com')."""
    if not from_header:
        return ""
    parsed = email.utils.parseaddr(from_header)
    return parsed[1] if parsed[1] else from_header

def extract_email_body(msg: email.message.Message) -> str:
    """Recursively extracts plain text or HTML content from an email message."""
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition"))
            if content_type == "text/plain" and "attachment" not in content_disposition:
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    try:
                        body += payload.decode(charset, errors="ignore")
                    except Exception:
                        body += payload.decode("utf-8", errors="ignore")
            elif content_type == "text/html" and "attachment" not in content_disposition and not body:
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    try:
                        html_content = payload.decode(charset, errors="ignore")
                    except Exception:
                        html_content = payload.decode("utf-8", errors="ignore")
                    # Basic HTML tag stripping
                    clean_text = re.sub('<[^<]+?>', '', html_content)
                    body += clean_text
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            charset = msg.get_content_charset() or "utf-8"
            try:
                body = payload.decode(charset, errors="ignore")
            except Exception:
                body = payload.decode("utf-8", errors="ignore")
        else:
            body = msg.get_payload() or ""
            if isinstance(body, list):
                body = "".join(str(b) for b in body)
    return body

@app.post("/decideUnsubscribe", response_model=UnsubscribeResponse)
async def decide_unsubscribe(request: Request) -> UnsubscribeResponse:
    raw_body = await request.body()
    raw_email_str = raw_body.decode("utf-8", errors="ignore")

    # Parse raw email
    msg = email.message_from_string(raw_email_str, policy=default)

    # Extract From address
    from_header = msg.get("From", "")
    user_email = extract_email_address(from_header)

    # Extract body content
    body_content = extract_email_body(msg)
    
    # Also consider subject line for unsubscribe intent
    subject_header = msg.get("Subject", "")
    
    combined_text = f"{subject_header}\n{body_content}".lower()

    # Determine unsubscribe request
    should_unsubscribe = False
    for keyword in UNSUBSCRIBE_KEYWORDS:
        if keyword in combined_text:
            should_unsubscribe = True
            break

    return UnsubscribeResponse(
        email=user_email,
        unsubscribe=should_unsubscribe
    )

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=5000, reload=False)

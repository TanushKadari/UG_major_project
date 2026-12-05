from email import message_from_string
from email.utils import parseaddr
import re
from fastapi import FastAPI, Request, HTTPException, status
from pydantic import BaseModel, EmailStr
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

@app.post(
    "/decideUnsubscribe",
    response_model=UnsubscribeResponse,
    responses={
        200: {
            "description": "Decision made",
            "content": {
                "application/json": {
                    "example": {"email": "c@sigparser.com", "unsubscribe": True}
                }
            }
        },
        400: {"description": "Invalid input or malformed email"}
    }
)
async def decide_unsubscribe(request: Request) -> UnsubscribeResponse:
    try:
        raw_body = await request.body()
        email_content = raw_body.decode("utf-8", errors="ignore")
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to read request body: {str(e)}"
        )

    if not email_content.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body cannot be empty."
        )

    try:
        msg = message_from_string(email_content)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to parse email message: {str(e)}"
        )

    # Extract sender email
    from_header = msg.get("From", "")
    _, parsed_email = parseaddr(from_header)

    if not parsed_email:
        # Fallback regex search for From header if parseaddr fails
        from_match = re.search(r"From:\s*([^\r\n]+)", email_content, re.IGNORECASE)
        if from_match:
            _, parsed_email = parseaddr(from_match.group(1))

    # Normalize extracted email or default if completely missing
    sender_email = parsed_email.strip() if parsed_email else "unknown@example.com"

    # Extract text content from email body safely
    body_text_parts = []
    try:
        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                if content_type == "text/plain":
                    payload = part.get_payload(decode=True)
                    if payload:
                        charset = part.get_content_charset() or "utf-8"
                        body_text_parts.append(payload.decode(charset, errors="ignore"))
        else:
            payload = msg.get_payload(decode=True)
            if payload:
                charset = msg.get_content_charset() or "utf-8"
                body_text_parts.append(payload.decode(charset, errors="ignore"))
            else:
                # If get_payload(decode=True) is empty for non-multipart, use string payload
                str_payload = msg.get_payload()
                if isinstance(str_payload, str):
                    body_text_parts.append(str_payload)
    except Exception:
        # Fallback to entire email content scan if multipart parsing fails
        body_text_parts.append(email_content)

    full_body_text = "\n".join(body_text_parts).lower()

    # Determine if unsubscribe keyword is present
    should_unsubscribe = False
    for keyword in UNSUBSCRIBE_KEYWORDS:
        if keyword in full_body_text:
            should_unsubscribe = True
            break

    return UnsubscribeResponse(
        email=sender_email,
        unsubscribe=should_unsubscribe
    )

if __name__ == "__main__":
    uvicorn.run("app:app", host="0.0.0.0", port=5000, reload=False)

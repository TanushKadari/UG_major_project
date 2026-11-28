# Semgrep rule tests for crypto_secrets.yaml (see injection.py for the annotation format).
import hashlib
import os

import jwt
from flask import Flask
from werkzeug.security import generate_password_hash

app = Flask(__name__)


def hashing(password, data):
    # ruleid: scai-weak-password-hash
    hashlib.md5(password.encode()).hexdigest()
    # ruleid: scai-weak-password-hash
    hashlib.sha256(password.encode("utf-8")).hexdigest()
    # ok: scai-weak-password-hash
    hashlib.sha256(data).hexdigest()
    # ok: scai-weak-password-hash
    generate_password_hash(password)


# ruleid: scai-hardcoded-flask-secret
app.secret_key = "dev-secret"
# ruleid: scai-hardcoded-flask-secret
app.config["SECRET_KEY"] = "changeme"
# ruleid: scai-hardcoded-flask-secret
app.config.update(JWT_SECRET_KEY="abc123")
# ok: scai-hardcoded-flask-secret
app.secret_key = os.environ["SECRET_KEY"]
# ok: scai-hardcoded-flask-secret
app.config["DEBUG_TB_ENABLED"] = "false"


def tokens(payload, token, key):
    # ruleid: scai-hardcoded-flask-secret
    jwt.encode(payload, "my-jwt-secret", algorithm="HS256")
    # ok: scai-hardcoded-flask-secret
    jwt.encode(payload, key, algorithm="HS256")
    # ruleid: scai-jwt-signature-not-verified
    jwt.decode(token, options={"verify_signature": False})
    # ruleid: scai-jwt-signature-not-verified
    jwt.decode(token, key, algorithms=["none"])
    # ok: scai-jwt-signature-not-verified
    jwt.decode(token, key, algorithms=["HS256"])

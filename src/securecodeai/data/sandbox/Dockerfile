# SecureCodeAI sandbox image: runs candidate fixes and their checks in isolation.
# Build it once with:   securecodeai sandbox build
FROM python:3.12-slim

# ping is only needed by the practice app's /ping feature.
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY sandbox-requirements.txt /tmp/sandbox-requirements.txt
RUN pip install --no-cache-dir -r /tmp/sandbox-requirements.txt && rm /tmp/sandbox-requirements.txt

# Never run code under test as root. 65534 is the standard "nobody" user.
USER 65534:65534
WORKDIR /tmp
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp

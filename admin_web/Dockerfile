FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY admin_web/requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt
COPY app/admin_protocol.py ./app/
COPY admin_web/ ./admin_web/
RUN install -d -m 0700 -o 10001 -g 10001 /var/lib/csm-web
USER 10001:10001
CMD ["python", "-m", "admin_web"]

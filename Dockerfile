FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && mkdir /data && chown 10001:10001 /data
COPY attachments.py pdf_text.py security.py safeguards.py auth.py mailbox_service.py panel.py server.py store.py index.html ./
USER 10001:10001
CMD ["uvicorn","server:app","--host","0.0.0.0","--port","8000","--no-access-log"]

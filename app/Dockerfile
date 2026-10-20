FROM python:3.12-alpine

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py agent_protocol.py wazuh_connector.py ./

RUN addgroup -S -g 10001 app && adduser -S -u 10001 app -G app \
    && mkdir -p /app/targets \
    && chown -R app:app /app/targets
USER app

EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "main:app"]

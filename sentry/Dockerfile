FROM python:3.11-alpine

WORKDIR /app

RUN pip install --no-cache-dir requests

COPY sentry.py /app/sentry.py

CMD ["python", "-u", "sentry.py"]

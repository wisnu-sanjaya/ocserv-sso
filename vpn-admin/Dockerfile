FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py kcsetup.py ./
COPY templates templates
COPY docs docs
RUN date -u +%FT%TZ > /app/BUILD_TIME
EXPOSE 8000
CMD ["gunicorn", "-b", "0.0.0.0:8000", "-w", "1", "--threads", "8", "--timeout", "120", "app:app"]

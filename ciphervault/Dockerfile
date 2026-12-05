FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -m appuser && mkdir -p /data && chown -R appuser /data /app
USER appuser
ENV APP_ENV=production DATABASE_PATH=/data/ciphervault.db STORAGE_DIR=/data/vault PORT=8000
EXPOSE 8000
CMD ["sh", "-c", "gunicorn wsgi:app --workers 2 --threads 4 --timeout 120 --bind 0.0.0.0:${PORT}"]

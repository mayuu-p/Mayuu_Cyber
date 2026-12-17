FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py schema.sql start.py ./
COPY static ./static
RUN mkdir -p /data/evidence && useradd --create-home --uid 10001 app && chown -R app:app /app /data
USER app
EXPOSE 8000
CMD ["python","start.py"]

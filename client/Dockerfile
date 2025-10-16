FROM python:3.9-slim
WORKDIR /app
COPY client.py ./
RUN pip install --no-cache-dir cryptography requests
VOLUME ["/app/data"]
CMD ["python", "client.py"]

FROM python:3.9-slim
WORKDIR /app
COPY validate_cert.py ./
RUN pip install --no-cache-dir cryptography requests
VOLUME ["/app/data"]
CMD ["python", "validate_cert.py"]



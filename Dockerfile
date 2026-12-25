FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY config/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir \
    fastapi "uvicorn[standard]" pydantic python-dotenv pyyaml kafka-python \
    elasticsearch numpy pandas scikit-learn joblib prometheus-client
COPY src /app/src
EXPOSE 27000
CMD ["uvicorn", "src.nids_api:app", "--host", "0.0.0.0", "--port", "27000"]

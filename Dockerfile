FROM node:22-alpine AS frontend
WORKDIR /build
COPY frontend/ ./
RUN npm install --no-audit --no-fund && npm run build

FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py auth.py .
COPY --from=frontend /build/dist ./frontend_dist
RUN useradd --create-home appuser
USER appuser
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]

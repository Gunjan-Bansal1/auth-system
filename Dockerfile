# ============================================================
# Dockerfile — Auth System (FastAPI + SQLite + SendGrid)
# ============================================================

# Use slim Python 3.11 image (smaller than full, no unnecessary tools)
FROM python:3.11-slim

# Set working directory inside the container
WORKDIR /app

# Install system-level dependencies needed by bcrypt / sendgrid
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libffi-dev \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first (Docker layer cache: only reinstalls if requirements change)
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy the entire project into the container
COPY . .

# Create the data directory where SQLite DB will live
# (mounted as a volume so data persists across container restarts)
RUN mkdir -p /app/data

# Expose the FastAPI port
EXPOSE 8000

# Run uvicorn — must bind to 0.0.0.0 so Docker port mapping works
# (127.0.0.1 would only be accessible inside the container)
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

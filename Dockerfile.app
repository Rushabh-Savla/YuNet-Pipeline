FROM nvcr.io/nvidia/tensorrt:25.01-py3
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libgl1 libglib2.0-0 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt requirements-auth.txt ./
RUN python3 -m pip install --no-cache-dir -r requirements.txt
COPY src/ /app/src/
COPY deploy/gunicorn.conf.py /app/deploy/gunicorn.conf.py
ENV PYTHONPATH=/app/src PYTHONUNBUFFERED=1 OPENCV_LOG_LEVEL=ERROR
WORKDIR /app/weights
EXPOSE 5000
CMD ["python3", "-m", "gunicorn", "-c", "/app/deploy/gunicorn.conf.py", "main_rtsp:app"]

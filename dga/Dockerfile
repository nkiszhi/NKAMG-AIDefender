FROM python:3.8.20-slim-bullseye
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 CUDA_VISIBLE_DEVICES=-1 MPLBACKEND=Agg TF_CPP_MIN_LOG_LEVEL=2 OMP_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2
ENV TF_NUM_INTRAOP_THREADS=2 TF_NUM_INTEROP_THREADS=2 MPLCONFIGDIR=/tmp/matplotlib
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --trusted-host mirrors.cloud.tencent.com -i http://mirrors.cloud.tencent.com/pypi/simple -r requirements.txt
COPY config.ini dga_detection.py feature_extraction.py service.py MODEL_MANIFEST.sha256 ./
COPY feeds/ ./feeds/
COPY data/model_27d_v1/ ./data/model_27d_v1/
COPY data/hmm_matrix.csv data/gib_model.pki data/tld.txt data/lstm_score_rank.csv data/n_gram_rank_freq.txt ./data/
RUN sha256sum -c MODEL_MANIFEST.sha256 && useradd --uid 10001 --no-create-home dga
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/readyz', timeout=3)"
CMD ["python", "service.py"]

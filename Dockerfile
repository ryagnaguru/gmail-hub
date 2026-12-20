FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/ryagnaguru/gmail-hub"
WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
COPY uv.lock ./
# dependencies come from the lock file and are hash-checked
RUN pip install --no-cache-dir uv && uv export --frozen --no-dev --no-emit-project -o /tmp/req.txt \
    && pip install --no-cache-dir --require-hashes -r /tmp/req.txt && pip install --no-cache-dir --no-deps . \
    && useradd -u 10001 -m hub && mkdir /data && chown hub /data
USER hub
ENV FASTMCP_CHECK_FOR_UPDATES=off GMAIL_HUB_DIR=/data FASTMCP_HOME=/data/fastmcp HOST=0.0.0.0 PORT=8000
VOLUME /data
EXPOSE 8000
CMD ["gmail-hub", "serve"]

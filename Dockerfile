FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/ryagnaguru/gmail-hub"
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd -u 10001 -m hub && mkdir /data && chown hub /data
USER hub
ENV GMAIL_HUB_DIR=/data FASTMCP_HOME=/data/fastmcp HOST=0.0.0.0 PORT=8000
VOLUME /data
EXPOSE 8000
CMD ["gmail-hub", "serve"]

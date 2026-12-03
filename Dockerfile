FROM node:24.21.0-bookworm-slim@sha256:51b1100cc2a83d370c6a60952e3f2989c8a43159d0e38586e090f3b3326efefd AS console-build

WORKDIR /console
COPY console/package.json console/package-lock.json ./
RUN npm ci
COPY console ./
RUN npm run build

FROM python:3.12.11-slim-bookworm@sha256:519591d6871b7bc437060736b9f7456b8731f1499a57e22e6c285135ae657bf7

ARG BBOT_VERSION=3.0.2
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG HTTPX_VERSION=1.12.0
ARG HTTPX_SHA256=9d8439e8b6c9aa7d1e2314817a392e00d5178da3af5652f7475f88868f418f76
ARG SUBFINDER_VERSION=2.16.0
ARG SUBFINDER_SHA256=1b7f9c608e9a5bd59e609a5e09710d63c5485e92d3d49dc2c16eb4fdbe10cb60
ARG DNSX_VERSION=1.3.1
ARG DNSX_SHA256=438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533
ARG NAABU_VERSION=2.6.1
ARG NAABU_SHA256=018c4c9884dea971eda860435ede3021d1150732f34cfd245498c6726d8cab90
ARG KATANA_VERSION=1.7.0
ARG KATANA_SHA256=fe1142d92f418549338ea46d67a472124878482e225d279e9a42700c75d76a4d
ARG GOWITNESS_VERSION=3.2.0
ARG GOWITNESS_SHA256=d315bf505691ea64a87f6231a757acfee0a94c024ab3531f35b3c52dad15895e
ARG NUCLEI_TEMPLATES_VERSION=10.4.9
ARG NUCLEI_TEMPLATES_SHA256=d7cd989935f9a84943cba8a193f567db37626dbf4e526ff57ba5b1f24badd5d6
ARG BUILD_SHA=unknown

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates chromium curl findutils git libmagic1 libpcap0.8 nmap tini unzip util-linux \
    && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    fetch_zip() { \
      tool="$1"; version="$2"; expected="$3"; archive="${tool}_${version}_linux_amd64.zip"; \
      curl --fail --location --retry 3 --output "/tmp/${archive}" \
        "https://github.com/projectdiscovery/${tool}/releases/download/v${version}/${archive}"; \
      echo "${expected}  /tmp/${archive}" | sha256sum -c -; \
      unzip -p "/tmp/${archive}" "${tool}" > "/usr/local/bin/${tool}"; \
      chmod 0755 "/usr/local/bin/${tool}"; \
      rm "/tmp/${archive}"; \
    }; \
    fetch_zip nuclei "${NUCLEI_VERSION}" "${NUCLEI_SHA256}"; \
    fetch_zip httpx "${HTTPX_VERSION}" "${HTTPX_SHA256}"; \
    fetch_zip subfinder "${SUBFINDER_VERSION}" "${SUBFINDER_SHA256}"; \
    fetch_zip dnsx "${DNSX_VERSION}" "${DNSX_SHA256}"; \
    fetch_zip naabu "${NAABU_VERSION}" "${NAABU_SHA256}"; \
    fetch_zip katana "${KATANA_VERSION}" "${KATANA_SHA256}"; \
    curl --fail --location --retry 3 --output /usr/local/bin/gowitness \
      "https://github.com/sensepost/gowitness/releases/download/${GOWITNESS_VERSION}/gowitness-${GOWITNESS_VERSION}-linux-amd64"; \
    echo "${GOWITNESS_SHA256}  /usr/local/bin/gowitness" | sha256sum -c -; \
    chmod 0755 /usr/local/bin/gowitness

RUN set -eux; \
    archive="/tmp/nuclei-templates-${NUCLEI_TEMPLATES_VERSION}.tar.gz"; \
    curl --fail --location --retry 3 --output "${archive}" \
      "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.tar.gz"; \
    echo "${NUCLEI_TEMPLATES_SHA256}  ${archive}" | sha256sum -c -; \
    mkdir -p /opt/nuclei-templates; \
    tar -xzf "${archive}" --strip-components=1 -C /opt/nuclei-templates; \
    rm "${archive}"

RUN pip install --no-cache-dir "bbot==${BBOT_VERSION}" "uv==0.12.20" \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin asm \
    && useradd --create-home --uid 10002 --shell /usr/sbin/nologin scanner \
    && install -d -o asm -g asm /data/evidence /data/bbot /data/nuclei-templates /data/tmp

RUN HOME=/home/scanner BBOT_HOME=/home/scanner/.bbot bbot --install-all-deps \
    && chown -R scanner:scanner /home/scanner /data/bbot

WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY app ./app
COPY src ./src
COPY --from=console-build /console/dist ./console/dist
RUN uv sync --frozen --no-dev --no-editable \
    && find /app/.venv -type d -exec chmod 0755 {} + \
    && find /app/.venv -type f -exec chmod go+r {} +

ENV PATH="/app/.venv/bin:/usr/local/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    HOME=/home/asm \
    ASM_SCANNER_HOME=/home/scanner \
    ASM_SCANNER_UID=10002 \
    ASM_SCANNER_GID=10002 \
    BBOT_HOME=/home/scanner/.bbot \
    CHROME_BIN=/usr/bin/chromium \
    ASM_BUILD_SHA=${BUILD_SHA} \
    TMPDIR=/data/tmp

USER asm
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["asm-worker"]

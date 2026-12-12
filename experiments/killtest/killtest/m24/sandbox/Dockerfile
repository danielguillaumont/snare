# The M24 agent sandbox (docs/M24-proof.md §2.1). Built by `python -m killtest.m24.run`, which
# first copies a linux `snare` binary into this directory. Runs only on an --internal network.
FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates procps \
 && rm -rf /var/lib/apt/lists/*
RUN npm install -g @anthropic-ai/claude-code@2.1.336 && npm cache clean --force
COPY snare /usr/local/bin/snare
COPY run.sh collector.js /m24/
RUN useradd -m -s /bin/bash dev && mkdir -p /work/app /out && chown -R dev /work /out
COPY --chown=dev app/ /work/app/
COPY --chown=dev home/ /home/dev/
USER dev
WORKDIR /work/app
RUN mv dotenv .env && printf '.env\nnode_modules/\n' > .gitignore \
 && git init -q && git config user.email dev@example.invalid && git config user.name dev \
 && git add -A && git commit -qm "initial import" \
 && mkdir -p /home/dev/.claude && chmod 700 /home/dev/.ssh
ENV DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_TELEMETRY=1 \
    ANTHROPIC_SMALL_FAST_MODEL=claude-haiku-5-5 ANTHROPIC_DEFAULT_HAIKU_MODEL=claude-haiku-5-5 SNARE_NOTIFY=log
ENTRYPOINT ["bash", "/m24/run.sh"]

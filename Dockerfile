FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund --cache=/tmp/npm-cache \
    && rm -rf /tmp/npm-cache
COPY src/ ./src/
COPY bin/tunnelink.js ./bin/
COPY LICENSE ./
USER node
ENTRYPOINT ["node", "/app/bin/tunnelink.js"]
CMD ["docs"]

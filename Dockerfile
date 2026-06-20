FROM node:20-alpine

WORKDIR /app

# No third-party runtime dependencies: copy the source and run.
COPY package.json ./
COPY bin ./bin
COPY lib ./lib

ENV PORT=8080
EXPOSE 8080

# Drop to a non-root user.
USER node

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD node -e "require('http').get('http://127.0.0.1:'+(process.env.PORT||8080)+'/health',r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"

CMD ["node", "bin/domainward.js"]

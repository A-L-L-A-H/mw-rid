FROM node:26-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json ./
COPY vite.config.ts ./
COPY packages/rid-sdk/package.json packages/rid-sdk/tsconfig.json packages/rid-sdk/
COPY apps/id/package.json apps/id/tsconfig.json apps/id/

RUN npm ci

COPY packages/rid-sdk/src packages/rid-sdk/src
COPY apps/id/src apps/id/src
COPY apps/id/client apps/id/client

RUN npm run build

FROM node:26-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production
ENV MW_RID_PORT=4480

COPY package.json package-lock.json ./
COPY packages/rid-sdk/package.json packages/rid-sdk/
COPY apps/id/package.json apps/id/
RUN npm ci --omit=dev

COPY --from=builder /app/packages/rid-sdk/dist packages/rid-sdk/dist
COPY --from=builder /app/apps/id/dist apps/id/dist

EXPOSE 4480
CMD ["node", "apps/id/dist/index.js"]

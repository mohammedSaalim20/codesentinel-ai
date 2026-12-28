# ---- Stage 1: Build the React/Vite frontend ----
FROM node:22-slim AS frontend-builder
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY index.html tsconfig.json vite.config.ts ./
COPY shared ./shared
COPY src ./src
COPY firebase-applet-config.json ./
RUN npm run build

# ---- Stage 2: Python FastAPI production image ----
FROM python:3.12-slim
WORKDIR /app

COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

COPY backend/app ./backend/app
COPY firebase-applet-config.json ./firebase-applet-config.json
COPY --from=frontend-builder /app/dist ./dist

# Create data dir for the local JSON store
RUN mkdir -p /app/data

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--app-dir", "backend", "--host", "0.0.0.0", "--port", "8000"]
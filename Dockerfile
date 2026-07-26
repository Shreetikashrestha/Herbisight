FROM node:20-alpine

WORKDIR /app

COPY package*.json ./
RUN npm install --omit=dev

COPY . .

RUN mkdir -p logs uploads

EXPOSE 3000

USER node

CMD ["node", "server.js"]

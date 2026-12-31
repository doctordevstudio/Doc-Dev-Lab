# Stage 1: Static zero-dependency build
FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/docdev-apklab-backend .

# Stage 2: Minimal runtime with TLS root CAs for api.groq.com
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && adduser -D -H appuser
WORKDIR /app
COPY --from=builder /out/docdev-apklab-backend /app/docdev-apklab-backend
USER appuser
EXPOSE 8080
ENTRYPOINT ["/app/docdev-apklab-backend"]
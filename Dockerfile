# Build stage
FROM golang:1.22-alpine AS builder

WORKDIR /app

# Install build dependencies
RUN apk add --no-cache git

# Copy go mod files first for better caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build binary
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o /pwsync ./cmd/pwsync

# Runtime stage
FROM alpine:latest

# Install ca-certificates for HTTPS requests (if needed in future)
RUN apk add --no-cache ca-certificates

# Create non-root user
RUN adduser -D -g '' pwsync

# Copy binary from builder
COPY --from=builder /pwsync /usr/local/bin/pwsync

# Create data and exports directories
RUN mkdir -p /data /exports && chown -R pwsync:pwsync /data /exports

# Switch to non-root user
USER pwsync

# Set working directory
WORKDIR /data

# Default entrypoint
ENTRYPOINT ["/usr/local/bin/pwsync"]

# Default command (show help)
CMD ["--help"]

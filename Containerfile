# Image for `redactr serve`, the Presidio-compatible detection service.
FROM docker.io/library/golang:1.26-alpine AS build
ENV GOTOOLCHAIN=local CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /redactr ./cmd/redactr

FROM gcr.io/distroless/static:nonroot
COPY --from=build /redactr /redactr
EXPOSE 5002
ENTRYPOINT ["/redactr", "serve", "--listen", "0.0.0.0:5002"]

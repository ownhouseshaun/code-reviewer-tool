FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /loandesk .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /loandesk /loandesk
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/loandesk"]

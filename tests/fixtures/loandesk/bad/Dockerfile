FROM golang:1.16
WORKDIR /src
COPY . .
RUN go build -o /loandesk .
EXPOSE 8080
CMD ["/loandesk"]

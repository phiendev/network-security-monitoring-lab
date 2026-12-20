FROM alpine:3.25

RUN apk add --no-cache iproute2 tcpdump

COPY entrypoint.sh /usr/local/bin/sensor-entrypoint.sh
RUN chmod +x /usr/local/bin/sensor-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/sensor-entrypoint.sh"]

FROM alpine:3.25

RUN apk add --no-cache \
    iproute2 \
    nmap \
    nmap-scripts \
    openssh-server \
    openssh-client-default \
    sshpass \
    nginx \
    dnsmasq \
    curl \
    bash

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY nginx.conf /etc/nginx/nginx.conf
COPY sshd_config /etc/ssh/sshd_config

RUN chmod +x /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

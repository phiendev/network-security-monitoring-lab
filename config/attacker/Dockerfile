FROM alpine:3.25

RUN apk add --no-cache \
    iproute2 \
    nmap \
    nmap-scripts \
    openssh-client-default \
    sshpass \
    bind-tools \
    curl \
    python3 \
    bash

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

CMD ["sleep", "infinity"]
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

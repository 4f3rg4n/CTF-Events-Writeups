FROM ubuntu:24.04

RUN apt-get update && \
    apt-get install -y gcc make socat && \
    rm -rf /var/lib/apt/lists/* && \
    useradd -m ctf-player

WORKDIR /home/ctf-player

COPY challenge.c .
COPY Makefile .
COPY ynetd .
COPY flag.h .

RUN make && \
    chown -R ctf-player:ctf-player /home/ctf-player && \
    chmod 755 chall ynetd && \
    chmod 400 flag.h

USER ctf-player
EXPOSE 80

CMD ["./ynetd", "-p", "80", "./chall"]
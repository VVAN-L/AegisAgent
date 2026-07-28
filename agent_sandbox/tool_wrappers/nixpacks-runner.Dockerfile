FROM alpine:3.20

RUN sed -i "s|https://dl-cdn.alpinelinux.org/alpine|https://mirrors.tuna.tsinghua.edu.cn/alpine|g" /etc/apk/repositories \
    && apk add --no-cache ca-certificates docker-cli docker-cli-buildx git bash

# The build context holds the static binary of the release archive, and the root certificates of the
# machine that builds: taka reads those of the system, and this image has none.
FROM scratch
# No `--chmod` here: it would also close the folders it makes, and with them /etc/resolv.conf.
COPY ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --chmod=755 taka /usr/local/bin/taka
USER 65532:65532
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/taka"]

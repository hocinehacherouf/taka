# The build context holds only the static binary of the release archive.
FROM scratch
COPY --chmod=755 taka /usr/local/bin/taka
USER 65532:65532
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/taka"]

FROM alpine:3.20 AS build
ADD --checksum=sha256:a3a728816a5937fbfd06d9987c8d8a1152c6a90de22a827b840079140021d030 https://example.com/tool.tgz /tool.tgz

FROM build AS final
USER app

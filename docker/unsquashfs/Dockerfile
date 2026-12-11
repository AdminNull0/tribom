# Minimal helper used by tribom to unpack squashfs root filesystems as data.
# tribom runs it with --network none and only mounts a temporary working directory.
# unsquashfs needs root inside the container to recreate ownership and special files faithfully;
# no firmware code is ever executed.
# Build: docker build -t tribom-unsquashfs:1 docker/unsquashfs
FROM alpine:3.20
RUN apk add --no-cache squashfs-tools tar
WORKDIR /w

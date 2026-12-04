ARG UBUNTU=24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852
FROM ubuntu:24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852 AS bpf
LABEL org.opencontainers.image.title="eclipse-agent-bpf" \
      org.opencontainers.image.authors="Rhythm113" \
      org.opencontainers.image.description="Eclipse - Security Operations Center: compiles the EDR and memory forensics eBPF objects (bpf/edr.bpf.c, bpf/memforensics.bpf.c) once with clang 18. The objects are CO-RE, so the same bytes are embedded in the 22.04, 24.04, 26.04 and 26.10 agents (20.04 builds it the same way in Dockerfile.focal)."
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang llvm libbpf-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /bpf
COPY bpf ./
RUN clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -I. -c edr.bpf.c -o edr.bpf.o \
 && llvm-strip -g edr.bpf.o \
 && clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -I. -c memforensics.bpf.c -o memforensics.bpf.o \
 && llvm-strip -g memforensics.bpf.o

FROM ubuntu:${UBUNTU} AS build
LABEL org.opencontainers.image.title="eclipse-agent-build" \
      org.opencontainers.image.authors="Rhythm113" \
      org.opencontainers.image.description="Eclipse - Security Operations Center: agent build stage. UBUNTU selects the release the agent is built for: 24.04 (default), 22.04, 26.04 or 26.10, as TAG@DIGEST for a repeatable build (packaging/build-debs.sh passes the pinned digests); 18.04 and 20.04 have their own Dockerfile.bionic and Dockerfile.focal."
ARG UBUNTU
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake pkg-config libssl-dev nlohmann-json3-dev \
    libssh-dev libsodium-dev ca-certificates libbpf-dev libelf-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY CMakeLists.txt ./
COPY packaging ./packaging
COPY src ./src
COPY tests ./tests
COPY fuzz ./fuzz
COPY bpf ./bpf
COPY cmake ./cmake
COPY --from=bpf /bpf/edr.bpf.o /bpf/memforensics.bpf.o /bpf-object/
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DECLIPSE_EDR_BPF_OBJECT=/bpf-object/edr.bpf.o \
      -DECLIPSE_MEMF_BPF_OBJECT=/bpf-object/memforensics.bpf.o \
 && cmake --build build -j2 \
 && ctest --test-dir build --output-on-failure \
 && strip build/eclipse-agent

FROM ubuntu:${UBUNTU}
ARG RUNTIME_LIBS="libssl3t64 libssh-4 libsodium23 libbpf1 libelf1t64"
LABEL org.opencontainers.image.title="eclipse-agent" \
      org.opencontainers.image.authors="Rhythm113" \
      org.opencontainers.image.description="Eclipse - Security Operations Center: host agent. RUNTIME_LIBS is libssl3 libssh-4 libsodium23 libbpf0 libelf1 on 22.04. EDR needs the container to run privileged in the host PID namespace."
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends ${RUNTIME_LIBS} ca-certificates smartmontools \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -m 0700 /etc/eclipse-agent /var/lib/eclipse-agent
COPY --from=build /src/build/eclipse-agent /usr/sbin/eclipse-agent
COPY --chmod=0600 packaging/agent.conf /etc/eclipse-agent/agent.conf
ENTRYPOINT ["/usr/sbin/eclipse-agent"]
CMD ["run"]

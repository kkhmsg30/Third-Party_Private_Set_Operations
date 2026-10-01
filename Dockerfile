FROM ubuntu:24.04 AS build

ARG TARGETARCH
ARG BUILD_JOBS=4
ENV CMAKE_BUILD_PARALLEL_LEVEL=${BUILD_JOBS}
RUN test "${TARGETARCH:-amd64}" = amd64 \
    && test "$(uname -m)" = x86_64 \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        autoconf automake build-essential ca-certificates cmake git \
        libtool ninja-build perl pkg-config python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# Use ordinary RUN commands so both the legacy builder and BuildKit execute them.
COPY src/secure_join.patch src/secure_join.patch
RUN mkdir -p build/deps \
    && git init build/deps/secure-join \
    && git -C build/deps/secure-join remote add origin https://github.com/ladnir/secure-join.git \
    && git -C build/deps/secure-join fetch --depth 1 origin 377ca63b9d8f4f6aede0d3a2e3d9078973a3ee10 \
    && git -C build/deps/secure-join checkout --detach FETCH_HEAD \
    && git -C build/deps/secure-join apply --check /workspace/src/secure_join.patch \
    && git -C build/deps/secure-join apply /workspace/src/secure_join.patch \
    && cmake -S build/deps/secure-join -B build/deps/secure-join/out/build/linux -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/opt/tppsi/secure-join -DCMAKE_INSTALL_LIBDIR=lib \
        -DFETCH_AUTO=ON -DSECUREJOIN_ENABLE_BOOST=ON \
        -DENABLE_MOCK_OT=OFF -DSECUREJOIN_ENABLE_FAKE_GEN=OFF \
        -DSODIUM_MONTGOMERY=OFF -DENABLE_MRR_TWIST=OFF \
        -DENABLE_BITPOLYMUL=OFF -DNO_ARCH_NATIVE=ON \
        -DPARALLEL_FETCH="$CMAKE_BUILD_PARALLEL_LEVEL" \
    && cmake --build build/deps/secure-join/out/build/linux \
    && cmake --install build/deps/secure-join/out/build/linux \
    && test -s /opt/tppsi/secure-join/lib/cmake/secureJoin/secureJoinTargets.cmake \
    && test -s /opt/tppsi/secure-join/lib/libsecureJoin.a

# Share secure-join's pinned libOTe installation.
RUN git init build/deps/volepsi \
    && git -C build/deps/volepsi remote add origin https://github.com/ladnir/volepsi.git \
    && git -C build/deps/volepsi fetch --depth 1 origin 59e06bca81a3287257522cd261bad71e37780642 \
    && git -C build/deps/volepsi checkout --detach FETCH_HEAD \
    && cmake -S build/deps/volepsi -B build/deps/volepsi/out/build/linux -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/opt/tppsi/vole -DCMAKE_INSTALL_LIBDIR=lib \
        -DCMAKE_PREFIX_PATH=/opt/tppsi/secure-join \
        -DFETCH_AUTO=ON -DFETCH_LIBOTE=OFF \
        -DVOLE_PSI_ENABLE_BOOST=ON -DVOLE_PSI_SODIUM_MONTGOMERY=OFF \
        -DSODIUM_MONTGOMERY=OFF -DVOLE_PSI_ENABLE_BITPOLYMUL=OFF \
        -DNO_ARCH_NATIVE=ON -DPARALLEL_FETCH="$CMAKE_BUILD_PARALLEL_LEVEL" \
    && cmake --build build/deps/volepsi/out/build/linux \
    && cmake --install build/deps/volepsi/out/build/linux \
    && install -m 644 build/deps/volepsi/out/build/linux/volePSI/config.h /opt/tppsi/vole/include/volePSI/config.h \
    && test -s /opt/tppsi/vole/lib/cmake/volePSI/volePSIConfig.cmake \
    && test -s /opt/tppsi/vole/lib/libvolePSI.a

# Preserve dependency licenses in the runtime image.
RUN mkdir -p /opt/tppsi/secure-join/share/tppsi \
    && cd build/deps \
    && find . -type d -name .git -prune -o -type f \
        \( -iname 'license*' -o -iname 'copying*' -o -iname 'copyright*' -o -iname 'notice*' \) \
        -exec cp --parents -t /opt/tppsi/secure-join/share/tppsi {} + \
    && printf 'secure-join %s\nvolepsi %s\n' \
        377ca63b9d8f4f6aede0d3a2e3d9078973a3ee10 \
        59e06bca81a3287257522cd261bad71e37780642 \
        > /opt/tppsi/secure-join/share/tppsi/sources.txt \
    && sha256sum /workspace/src/secure_join.patch >> /opt/tppsi/secure-join/share/tppsi/sources.txt

# The selected DDH backend calls OpenSSL's x25519_scalar_mulx directly.
RUN python3 -c 'import urllib.request; urllib.request.urlretrieve("https://codeload.github.com/openssl/openssl/tar.gz/refs/tags/openssl-3.0.22", "build/deps/openssl-3.0.22.tar.gz")' \
    && printf '%s  %s\n' 3ece7b957a36cdbbe4dde080d96efe099dc46287bdb586687f277e4f20444c52 build/deps/openssl-3.0.22.tar.gz | sha256sum -c - \
    && tar -xzf build/deps/openssl-3.0.22.tar.gz -C build/deps \
    && python3 -c 'from pathlib import Path; p = Path("build/deps/openssl-openssl-3.0.22/crypto/ec/curve25519.c"); text = p.read_text(); old = "static void x25519_scalar_mulx("; assert text.count(old) == 1, "unexpected OpenSSL x25519_scalar_mulx declaration"; p.write_text(text.replace(old, "void x25519_scalar_mulx(", 1))' \
    && cd build/deps/openssl-openssl-3.0.22 \
    && ./Configure linux-x86_64 no-shared no-tests enable-ec_nistp_64_gcc_128 \
        --prefix=/opt/tppsi/openssl-3.0.22 --libdir=lib \
    && make -j "$CMAKE_BUILD_PARALLEL_LEVEL" build_libs \
    && make install_dev \
    && test -s /opt/tppsi/openssl-3.0.22/lib/libcrypto.a \
    && printf '%s\n' openssl-3.0.22-a279090b9cd6b682a5a178410765a63e619fa2d9-export-mulx-v1 \
        > /opt/tppsi/openssl-3.0.22/tppsi-source.txt

COPY CMakeLists.txt ./
COPY include/ include/
COPY src/ src/
RUN cmake -S . -B build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_TESTING=OFF \
        -DTPPSI_VOLE_PREFIX=/opt/tppsi/vole \
        -DTPPSI_SECURE_JOIN_PREFIX=/opt/tppsi/secure-join \
        -DTPPSI_OPENSSL_PREFIX=/opt/tppsi/openssl-3.0.22 \
    && cmake --build build \
    && cmake --install build --prefix /opt/tp

FROM ubuntu:24.04 AS runtime
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        libgomp1 libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY --from=build /opt/tp/bin/tp /workspace/build/tp
COPY --from=build /opt/tppsi/secure-join/share/tppsi/ /usr/share/doc/tp/dependencies/
COPY --from=build /workspace/src/comm_tp/LICENSE /usr/share/doc/tp/comm-tp-LICENSE
COPY --from=build /workspace/src/shuffle_backend/LICENSE /usr/share/doc/tp/shuffle-backend-LICENSE
COPY --from=build /workspace/build/deps/openssl-openssl-3.0.22/LICENSE.txt /usr/share/doc/tp/openssl-LICENSE.txt
RUN ln -s /workspace/build/tp /usr/local/bin/tp
CMD ["tp", "--help"]

#!/bin/bash
# netmill: cross-build on Linux for Linux/AMD64 | Windows/AMD64

OS=${OS:-linux}
CPU=${CPU:-amd64}
JOBS=${JOBS:-$(nproc)}
ARGS=${@@Q}

IMAGE_NAME=netmill-debtx-builder
CONTAINER_NAME=netmill_debtx_build
if test "$OS" == "windows" ; then
	IMAGE_NAME=netmill-win64-builder
	CONTAINER_NAME=netmill_win64_build
fi

set -xe

NML_DIR="$(dirname "$0")"

if ! podman container exists $CONTAINER_NAME ; then
	if ! podman image exists $IMAGE_NAME ; then
		# Create builder image
		podman build -t $IMAGE_NAME -f "$NML_DIR/builder/Dockerfile.$OS-$CPU" .
	fi

	# Create builder container
	podman create --attach --tty \
	 -v "$(pwd)":/build:Z \
	 -v "$NML_DIR/..":/src:Z \
	 --workdir /build \
	 --name $CONTAINER_NAME \
	 $IMAGE_NAME \
	 sleep 3600
fi

if ! podman container top $CONTAINER_NAME ; then
	# Start container in background
	podman start --attach $CONTAINER_NAME &
	# Wait until the container is ready
	while ! podman container top $CONTAINER_NAME ; do
		sleep .5
	done
fi

# Prepare build script

ODIR=${ODIR:-_$OS-$CPU}
ARGS_OS=""
XDP_ENABLE=1
TESTS_RUN=0

if [[ "$OS" == "windows" ]]; then
	ARGS_OS="OS=windows"
	XDP_ENABLE=0
	TESTS_RUN=0
fi

cat >build.sh <<EOF
set -xe

export PATH=\$PATH:/usr/lib/llvm-19/bin
mkdir -p $ODIR

# if test "$XDP_ENABLE" == "1" ; then
# 	make -j$JOBS bpf xdp \
# 	 -C 3pt
# fi

make -j$JOBS \
 -C $ODIR \
 -f /src/netmill/Makefile \
 ROOT_DIR=/src \
 $ARGS_OS \
 CFLAGS_USER=-fno-diagnostics-color \
 NML_MOD_FW=0 \
 $ARGS

if test "$TESTS_RUN" == "1" ; then
	cd $ODIR/netmill-0
	bash /src/netmill/test.sh all
fi
EOF

# Build inside the container
podman exec $CONTAINER_NAME \
 bash build.sh

#!/bin/sh
# Build the web interface's static export and stage it where web/ui embeds it
# from (web/ui/dist), for packaging/build-binaries.sh to build in.
#
# Usage: packaging/build-frontend.sh
#
# A tree without web/frontend has no web interface to build: this says so and
# succeeds, and the binaries are built without it. Run from the repository
# root; needs node and npm when the frontend is present.
set -eu

frontend=web/frontend
dist=web/ui/dist

if [ ! -f "${frontend}/package.json" ]; then
	echo "build-frontend: no ${frontend} in this tree; the binaries are built without a web interface"
	exit 0
fi

command -v npm >/dev/null 2>&1 || {
	echo "build-frontend: ${frontend} is present but npm is not on PATH" >&2
	exit 1
}

(cd "${frontend}" && npm ci && npm run build)

test -f "${frontend}/out/index.html" || {
	echo "build-frontend: the build left no ${frontend}/out/index.html" >&2
	exit 1
}

# Replace whatever an earlier build staged, keeping the placeholder that holds
# the directory in git.
mkdir -p "${dist}"
find "${dist}" -mindepth 1 ! -name .keep -exec rm -rf {} +
cp -R "${frontend}/out/." "${dist}/"
echo "build-frontend: staged the static export in ${dist}"

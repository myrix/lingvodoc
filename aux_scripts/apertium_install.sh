#!/bin/bash

# Optional --prefix flag (before the positional install dir). Default
# /usr/local matches the historical host behaviour (`make install` writes
# into /usr/local/{bin,share,...}). Container installs pass e.g.
# --prefix=$HOME/.local so per-parser driver stubs don't land in
# /usr/local/bin — the backend reads parser data from the per-parser
# source tree directly via `apertium -d <install_dir>/apertium-<lang>`,
# so the install-prefix only affects those vestigial driver stubs.
PREFIX=/usr/local
while [[ "${1:-}" == --* ]]; do
    case "$1" in
        --prefix) PREFIX="$2"; shift 2 ;;
        --prefix=*) PREFIX="${1#*=}"; shift ;;
        *) echo "Unknown flag: $1"; exit 1 ;;
    esac
done

if [ $# -eq 0 ]; then
    echo -e "Needs one parameter: the path to the directory where apertium packages should be installed ";
    exit 1;
fi;
if ! [ -d "$1" ]; then
    echo -e "Passed parameter is not a valid path. ";
    exit 1;
fi;

# Base apt-level toolchain install — skipped if apertium is already present
# (dev container's Dockerfile bakes these packages in at build time; re-runs
# from the container-init recipe would also fail without root). Host-side
# first-time install still hits this branch and does the apt work.
if ! command -v apertium >/dev/null 2>&1; then
    locale-gen en_US.UTF-8 && update-locale;
    curl -sS https://apertium.projectjj.com/apt/install-nightly.sh | bash;
    apt install -y lttoolbox apertium-all-dev apertium-lex-tools apertium-separable hfst libhfst-dev cg3 cg3-dev autoconf automake libtool libfoma0 zip;
fi

if [ $# -gt 1 ]; then

# Assuming we got a list of specific parsers to update.

PARSER_LIST=("${@:2}");

else

# Updating all parsers.

PARSER_LIST=( \
  "apertium-kaz" \
  "apertium-tat" \
  "apertium-rus" \
  "apertium-kaz-rus" \
  "apertium-tat-rus" \
  "apertium-sah" \
  "apertium-bak" \
  "apertium-tat-bak" \
  "apertium-tyv" \
  "apertium-eng" \
  "apertium-hye" \
  "apertium-krc" \
  "apertium-krl" \
  "apertium-jpn" \
  "apertium-jpn-eng" \
  "apertium-jpn_yypy22" \
);

fi;

# pkg-config's default search path is /usr/local/share/pkgconfig + /usr/share/
# pkgconfig. Host installs (default PREFIX=/usr/local) land .pc files in the
# default path, so bilingual parsers find their monolingual deps naturally.
# Non-default prefixes (container: $HOME/.local) land .pc files in
# $PREFIX/share/pkgconfig/ — not on the default search path. Prepend $PREFIX's
# pkgconfig dirs so bilingual parsers (apertium-kaz-rus etc.) can locate their
# monolingual deps (apertium-kaz, apertium-rus) during ./configure.
export PKG_CONFIG_PATH="$PREFIX/share/pkgconfig:$PREFIX/lib/pkgconfig:${PKG_CONFIG_PATH:-}"

for PARSER_NAME in "${PARSER_LIST[@]}"; do

  if grep -q '_' <<< "$PARSER_NAME"; then
    PATH_NAME=$(sed -r 's|^(.*)_(.*)$|\2/\1|' <<< "$PARSER_NAME");
  else
    PATH_NAME="apertium/$PARSER_NAME";
  fi;

  if ! [ -d "$1/$PARSER_NAME" ]; then
    git clone https://github.com/$PATH_NAME $1/$PARSER_NAME;
  else
    pushd $1/$PARSER_NAME && git pull && popd;
  fi;

  pushd $1/$PARSER_NAME && ./autogen.sh && ./configure --prefix="$PREFIX" && make && make install && popd;

done;

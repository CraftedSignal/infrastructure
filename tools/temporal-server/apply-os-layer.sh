#!/bin/sh
# Dockerfile ADD does not apply OCI whiteouts. Apply the reviewed filesystem delta
# with tar and explicitly remove its whiteout targets before extracting files.
set -eu
layer=$1
root=${2:-/}
tar -tf "$layer" | while IFS= read -r name; do
  case "$name" in
    /*|..|../*|*/../*|*/..) echo "Unsafe OS layer path: $name" >&2; exit 1 ;;
    */.wh..wh..opq|.wh..wh..opq) echo 'Opaque whiteouts require an OCI layer builder' >&2; exit 1 ;;
    */.wh.*)
      directory=${name%/*}
      basename=${name##*/.wh.}
      case "$basename" in ''|.|..) echo 'Unsafe whiteout name' >&2; exit 1 ;; esac
      target=$root/$directory/$basename
      test ! -d "$target"
      rm -f -- "$target"
      ;;
    .wh.*)
      basename=${name#.wh.}
      case "$basename" in ''|.|..) echo 'Unsafe whiteout name' >&2; exit 1 ;; esac
      target=$root/$basename
      test ! -d "$target"
      rm -f -- "$target"
      ;;
  esac
done
tar -xf "$layer" -C "$root" --exclude='*/.wh.*' --exclude='.wh.*'

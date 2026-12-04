#!/usr/bin/env bash
# Joins the recorded scene clips of each video into one MP4 and one WebM (website/demo/README.md).
#   assemble.sh <recordings dir> <output dir>
set -euo pipefail
IN=$1 OUT=$2
mkdir -p "$OUT"
for video in walkthrough weather; do
  [ -d "$IN/$video" ] || continue
  list=$(mktemp)
  for clip in "$IN/$video"/[0-9]*.webm; do
    norm="${clip%.webm}.norm.mp4"
    # Playwright starts each clip with a blank frame or two; trim 0.3 s.
    ffmpeg -v error -y -ss 0.3 -i "$clip" -vf "fps=30,scale=1280:720,format=yuv420p" -c:v libx264 -preset veryfast -crf 20 -an "$norm"
    echo "file '$norm'" >> "$list"
  done
  ffmpeg -v error -y -f concat -safe 0 -i "$list" -c:v libx264 -preset slow -crf 24 -movflags +faststart -pix_fmt yuv420p "$OUT/$video.mp4"
  ffmpeg -v error -y -i "$OUT/$video.mp4" -c:v libvpx-vp9 -b:v 0 -crf 38 -row-mt 1 "$OUT/$video.webm"
  ffmpeg -v error -y -ss 2 -i "$OUT/$video.mp4" -frames:v 1 -q:v 4 "$OUT/$video-poster.jpg"
  rm -f "$list"
done
ls -la "$OUT"

#!/bin/bash
# Run on DATASET from the uploaded folder (~/to_dataset): build V27b from the already published V27 (no checkpoint upload)
# -> replace 4 files from patch_V27b -> check every file -> publish V27b.
set -e
H="$(cd "$(dirname "$0")" && pwd)"
SRC=~/whitesec-data/models/V27
D=~/whitesec-data/incoming/handoff_model_V27b
M="$D/model_V27b"
cd "$H"
sha256sum -c --quiet SHA256SUMS_patch.txt && echo "Patch OK: $(wc -l < SHA256SUMS_patch.txt) files"
[ -f "$SRC/thresholds.json" ] || { echo "Missing $SRC (V27 not published on this Dataset?) - stop"; exit 1; }
[ -e "$D" ] && chmod -R u+w "$D"            # published copies are read-only
rm -rf "$D"; mkdir -p "$M"
cp -a "$SRC/." "$M/"
chmod -R u+w "$M"
rm -f "$M/SHA256SUMS" "$M/MODEL.json" "$M/KHOA_V27.json"
( cd "$M" && sha256sum -c --quiet "$H/BASE_FROM_V27.txt" && echo "Base from V27 OK: $(wc -l < "$H/BASE_FROM_V27.txt") files" )
cp -a "$H/patch_V27b/." "$M/"
sed 's#  #  model_V27b/#' "$H/SHA256SUMS_V27b.txt" > "$D/SHA256SUMS.txt"
EXTRA=$(cd "$M" && find . -type f | sed 's#^\./##' | sort | comm -23 - <(cut -c67- "$H/SHA256SUMS_V27b.txt" | sort))
[ -z "$EXTRA" ] || { echo "Unexpected files in package: $EXTRA"; exit 1; }
( cd "$D" && sha256sum -c --quiet SHA256SUMS.txt && echo "Integrity OK: $(wc -l < SHA256SUMS.txt) files" )
whitesec-model publish V27b "$D" --dataset v2.8 \
  --note "V27b = V27 checkpoint + T1 thresholds (test 0.453), 1 threshold/group, no pass-2, 5-line region; adapter infer-v27b-1 (no OOM on 2 GB); val in-sample macro-F1 0.501"
whitesec-model list | tail -5
echo "Next: run one scan on the Dashboard so the Pipeline worker downloads store/V27b, then run switch_gpu_V27b_pipeline.sh on PIPELINE."

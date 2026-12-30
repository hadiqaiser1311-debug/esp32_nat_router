#!/bin/sh
# Run the device-side tests in Espressif's QEMU. Source ESP-IDF first.
# Needs: python $IDF_PATH/tools/idf_tools.py install qemu-xtensa
set -e
cd "$(dirname "$0")"
idf.py -D IDF_TARGET=esp32 build >/dev/null
(cd build && esptool.py --chip esp32 merge_bin -o flash.bin --fill-flash-size 4MB @flash_args >/dev/null)
timeout 420 qemu-system-xtensa -nographic -machine esp32 -drive file=build/flash.bin,if=mtd,format=raw | tee build/qemu.log | grep -E "PHASE|WEB|QFAIL|heap|stack free|Guru|panic|overflow" &
while ! grep -qE "PHASE2|Guru|overflow" build/qemu.log 2>/dev/null; do sleep 2; done
pkill -f "file=build/flash.bin" || true
grep -q "PHASE1 checks=[0-9]* fails=0" build/qemu.log && grep -q "PHASE2 checks=[0-9]* fails=0" build/qemu.log && echo "QEMU: PASS"

#!/bin/sh
# Build and run the NetGuard host tests with AddressSanitizer and UBSan
set -e
cd "$(dirname "$0")"
sed -n 's/^TEST(\([a-z0-9_]*\)).*/RUN(\1);/p' test_netguard.c > tests.inc
N=../../components/netguard
${CC:-gcc} -std=c11 -g -O1 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
  -I$N -I$N/include test_netguard.c $N/netguard.c $N/netguard_lists.c $N/netguard_cmd.c -o test_netguard
./test_netguard
rm -f test_netguard tests.inc

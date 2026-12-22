#!/usr/bin/env bash
# Unit test for src/lan_wire.hpp (lan_mesh frame + beacon codec, address policy, peer table, limiter).
set -euo pipefail
cd "$(dirname "$0")"
NLOHMANN=$(find /nix/store -maxdepth 5 -name json.hpp -path '*nlohmann*' 2>/dev/null | head -1)
SSL=$(find /nix/store -maxdepth 4 -name libcrypto.so -path '*openssl-3*' 2>/dev/null | head -1 | xargs -r dirname | xargs -r dirname)
NLOHMANN_INC=""
if [ -n "$NLOHMANN" ]; then NLOHMANN_INC="-I$(dirname "$(dirname "$NLOHMANN")")"; elif [ -f /usr/include/nlohmann/json.hpp ]; then NLOHMANN_INC="-I/usr/include"; fi
g++ -std=c++17 -Wall -Wextra -Werror -I../src -I../../core/src $NLOHMANN_INC \
    ${SSL:+-I"$SSL/include" -L"$SSL/lib" -Wl,-rpath,"$SSL/lib"} \
    wire_test.cpp -o /tmp/lan_mesh_wire_test -lcrypto
/tmp/lan_mesh_wire_test

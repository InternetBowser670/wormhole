EMCC ?= C:/Users/joshu/emsdk/upstream/emscripten/emcc.exe
OUT_WASM := ../../../web/net-wasm.wasm

CXXFLAGS := -std=c++20 -O3 -flto -fno-exceptions -fno-rtti -Wall -Wextra -Werror
LDFLAGS := -sSTANDALONE_WASM=1 -sMALLOC=emmalloc -sALLOW_MEMORY_GROWTH=1 --no-entry \
	-sEXPORTED_FUNCTIONS=_wh_alloc,_wh_free,_wh_x25519,_wh_hash,_wh_hmac,_wh_hkdf_extract,_wh_hkdf_expand,_wh_hkdf_expand_label,_wh_derive_secret,_wh_tls12_prf,_wh_inflate

SRCS := wasm_api.cpp x25519.cpp hash.cpp inflate.cpp

.PHONY: all clean

all: $(OUT_WASM)

$(OUT_WASM): $(SRCS) x25519.hpp hash.hpp inflate.hpp
	$(EMCC) $(CXXFLAGS) $(LDFLAGS) $(SRCS) -o $(OUT_WASM)

clean:
	rm -f $(OUT_WASM)

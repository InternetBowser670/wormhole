EMCC ?= C:/Users/joshu/emsdk/upstream/emscripten/emcc.exe
OUT_WASM := ../../../web/proto-wasm.wasm

CXXFLAGS := -std=c++20 -O3 -flto -fno-exceptions -fno-rtti -Wall -Wextra -mbulk-memory -mno-simd128
LDFLAGS := -sSTANDALONE_WASM=1 -sMALLOC=emmalloc -sALLOW_MEMORY_GROWTH=1 --no-entry \
	-sSTACK_SIZE=65536 -sINITIAL_MEMORY=1048576 \
	-sEXPORTED_FUNCTIONS=_wh_alloc,_wh_free,_wh_jar_create,_wh_jar_free,_wh_jar_clear,_wh_jar_set_many,_wh_jar_consume_dirty,_wh_jar_header,_wh_jar_match,_wh_jar_dump,_wh_jar_size,_wh_jar_load,_wh_chunked_create,_wh_chunked_free,_wh_chunked_reset,_wh_chunked_feed,_wh_chunked_eof,_wh_chunked_body,_wh_chunked_err,_wh_content_length_status,_wh_ws_decoder_create,_wh_ws_decoder_free,_wh_ws_decoder_fail,_wh_ws_decoder_plain,_wh_ws_feed,_wh_ws_encode

SRCS := wasm_api.cpp cookie.cpp http_framing.cpp ws_frame.cpp

.PHONY: all clean

all: $(OUT_WASM)

$(OUT_WASM): $(SRCS) cookie.hpp http_framing.hpp ws_frame.hpp
	$(EMCC) $(CXXFLAGS) $(LDFLAGS) $(SRCS) -o $(OUT_WASM)

clean:
	rm -f $(OUT_WASM)

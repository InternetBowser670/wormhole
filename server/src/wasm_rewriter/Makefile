EMCC ?= C:/Users/joshu/emsdk/upstream/emscripten/emcc.exe
OUT := ../../../web/rewriter-wasm.wasm
SRCS := url.cpp charset.cpp css.cpp js_rewriter.cpp html.cpp wasm_api.cpp

EMFLAGS := -std=c++20 -O3 -flto -fno-exceptions -fno-rtti \
  -mbulk-memory \
  -Wall -Wextra \
  -sSTANDALONE_WASM=1 -sMALLOC=emmalloc -sALLOW_MEMORY_GROWTH=1 \
  -sSTACK_SIZE=524288 -sINITIAL_HEAP=1048576 \
  --no-entry

ifeq ($(OS),Windows_NT)
  # msys bash turns \r in a backslash path into a carriage return, so copy with cp.
  MV := cp -f
  RM := rm -f
  OUT_WIN := ../../../web/rewriter-wasm.wasm
else
  MV := mv -f
  RM := rm -f
  OUT_WIN := $(OUT)
endif

all: $(OUT)

$(OUT): $(SRCS) ascii.hpp unicode_id.hpp url.hpp charset.hpp css.hpp js_rewriter.hpp html.hpp
	$(EMCC) $(SRCS) $(EMFLAGS) -o rewriter-wasm.wasm
	$(MV) rewriter-wasm.wasm $(OUT_WIN)
	rm -f rewriter-wasm.wasm

clean:
	$(RM) $(OUT_WIN)

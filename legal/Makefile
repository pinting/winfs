CC ?= gcc
GO ?= go

SIM_SRCS := \
	sim/global.c sim/token.c sim/lex.c sim/stream.c sim/text.c \
	sim/tokenarray.c sim/debug.c sim/utf8.c sim/ForEachFile.c \
	sim/fname.c sim/Malloc.c sim/any_int.c sim/idf.c sim/runs.c \
	sim/percentages.c sim/sim.c sim/options.c sim/newargs.c \
	sim/hash.c sim/compare.c sim/add_run.c sim/pass1.c sim/pass2.c \
	sim/pass3.c sim/properties.c sim/clang.c

SIM_CFLAGS := -DUNIX -DVERSION=\"3.0.5\" -O2

GO_SRCS := go.mod $(wildcard *.go)

build: $(SIM_SRCS) $(GO_SRCS)
	@mkdir -p bin
	$(CC) $(SIM_CFLAGS) -o bin/sim_c $(SIM_SRCS)
	$(GO) build -o check .

run: build
	./check

clean:
	rm -rf bin check sim/*.o

.PHONY: build run clean

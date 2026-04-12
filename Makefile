SRC = $(wildcard src/*.c)
OBJ = $(patsubst src/%.c, build/%.o, $(SRC))

all: bin/app

bin/app: $(OBJ)
	mkdir -p bin
	gcc $(OBJ) -o $@ -lseccomp

build/%.o: src/%.c
	mkdir -p build
	gcc -Iinclude -c $< -o $@

clean:
	rm -rf build bin
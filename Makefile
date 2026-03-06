SRC = src/main.c src/rootfs.c
OBJ = build/main.o build/rootfs.o

TARGET = bin/app

all: $(TARGET)

$(TARGET): $(OBJ)
	gcc $(OBJ) -o $(TARGET)

build/%.o: src/%.c
	gcc -Iinclude -c $< -o $@

clean:
	rm -rf build/*.o bin/app
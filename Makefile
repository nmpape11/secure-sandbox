SRC = src/main.c
OBJ = build/main.o

TARGET = bin/app

all: $(TARGET)

$(TARGET): $(OBJ)
	gcc $(OBJ) -o $(TARGET)

build/%.o: src/%.c
	gcc -c $< -o $@

clean:
	rm -rf build/*.o bin/app
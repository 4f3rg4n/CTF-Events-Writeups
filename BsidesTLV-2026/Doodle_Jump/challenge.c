#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>

#define MAX_BLOCKS 0xFF

char *blocks[MAX_BLOCKS] = {0};
size_t ctr = 0;

enum log_type {
    error,
    info
};

size_t input(char *msg) {
    size_t size;
    printf("%s", msg);
    scanf("%zu", &size);
    getchar();
    return size;
}

void Log(enum log_type type, char *msg, ...) {
    va_list args;
    va_start(args, msg);
    if(type == error)
        printf("[ERROR] ");
    else if(type == info) 
        printf("[INFO] ");
    vprintf(msg, args);
    puts("");
    va_end(args);
}

void land() {
    char ch;
    size_t size   = input("size: ");
    size_t offset = input("offset: ");
    if(ctr >= MAX_BLOCKS) {
        Log(error, "no more blocks, you are too high.");
        return;
    }
    if(offset > size) {
        Log(error, "can't land, offset is outside block.");
        return;
    }
    if ((blocks[ctr] = malloc(size)) == NULL) {
        Log(error, "block allocation failed.");
        return;
    }
    Log(info, "reading %zu bytes from offset %zu into block #0x%02x...", size-offset, offset, ctr);
    while(offset < size && (ch = getchar()) != '\n') 
        blocks[ctr][offset++] = ch;
    ctr++;
}

void jump() {
    size_t idx = input("block: ");
    if(idx >= ctr) {
        Log(error, "invalid block.");
        return;
    }
    free(blocks[idx]);
}

void main() {
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    
    puts("== Doodle Jump ||(^^)> ==\n");

    while(1) {
        puts("1. (L)and");
        puts("2. (J)ump");
        puts("3. (E)xit");
        putchar('>');
        char action = getchar();
        switch (action) {
        case 'L':
            land();
            break;
        case 'J':
            jump();
            break;
        case 'E':
            exit(0);
        default:
            Log(error, "invalid action.");
            break;
        }
    }
}